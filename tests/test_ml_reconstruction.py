"""Reassembly of synthetic fragmented files with known contents and offsets."""

from __future__ import annotations

import os
import random
import unittest
import zipfile
import zlib

from core.ml import validation
from tests.ml_fixtures import Image, TempDir, archive, noise, png

try:
    import numpy as np
    from core.ml import reconstruction
    from core.ml.fragment_store import FragmentStore
    from core.ml.reconstruction import (
        CONTIGUOUS, INCONCLUSIVE, VALIDATED, Cancelled, Reconstructor, crc_shift,
    )
except ImportError:
    np = None


@unittest.skipIf(np is None, "numpy is not installed")
class ReconstructionCase(unittest.TestCase):
    def attempts(self, image, preferred=None, types=("PNG", "ZIP", "DOCX"), recovered=(),
                 cancelled=lambda: False, seconds=30.0, gaps=(), block=None):
        """Run the engine on an image; *gaps* are unreadable (start, end) ranges.

        *block* is the size that the model uses, if it is not the cluster size.
        """
        store = FragmentStore(os.path.join(TempDir(self).path, "work"), block or image.block,
                              1 << 30, 0)
        self.addCleanup(store.close)
        data, at = bytes(image.data), 0
        for start, end in list(gaps) + [(len(data), len(data))]:
            store.feed(at, data[at:start])
            at = end
        store.seal()
        first = np.zeros(store.count, bool)
        for offset in preferred or ():
            first[store.slot_at(offset)] = True
        engine = Reconstructor(store, types, first, set(recovered), cancelled, seconds)
        try:
            return list(engine.run())
        finally:
            engine.close()

    def assert_rebuilt(self, attempts, content, expected):
        good = [item for item in attempts if item.status == VALIDATED]
        self.assertEqual(len(good), 1, [item.reason for item in attempts])
        self.assertEqual(good[0].data, content)
        self.assertEqual([tuple(extent.values()) for extent in good[0].extents], expected)
        return good[0]


class TestPng(ReconstructionCase):
    def test_fragments_in_and_out_of_physical_order(self):
        content = png()                       # nine clusters
        for pieces in ([(10, 4), (40, 9)], [(60, 3), (20, 9)], [(50, 2), (5, 3), (30, 9)]):
            with self.subTest(pieces=pieces):
                image = Image(100)
                expected = image.put(content, pieces)
                self.assert_rebuilt(self.attempts(image), content, expected)

    def test_512_byte_blocks(self):
        content = png(2, 60, 40)
        image = Image(200, block=512)
        expected = image.put(content, [(20, 5), (90, 99)])
        self.assert_rebuilt(self.attempts(image), content, expected)

    def test_file_system_clusters_smaller_than_the_blocks(self):
        for size in (512, 1024, 2048):
            for phase in (0, 512, 1536):
                for content in (png(3), archive(4), archive(5, docx=True)):
                    with self.subTest(size=size, phase=phase, kind=content[:4]):
                        image = Image(300 * 1024 // size, block=size, phase=phase)
                        # Neither piece starts or ends at a multiple of 4096.
                        middle = len(content) // 2 // size | 1
                        expected = image.put(content, [(100 * 1024 // size + 1, middle),
                                                       (10 * 1024 // size + 1, 999)])
                        self.assert_rebuilt(self.attempts(image, block=4096), content, expected)

    def test_small_clusters_next_to_a_rebuilt_file_stay_available(self):
        # The end of one file and the start of the next share a 4096-byte block.
        first, second = png(3), png(4)
        clusters = -(-len(first) // 1024)
        image = Image(400, block=1024)
        expected = [image.put(first, [(201, 9), (21, 999)])]
        expected.append(image.put(second, [(21 + clusters - 9, 7), (301, 999)]))
        good = [item for item in self.attempts(image, block=4096) if item.status == VALIDATED]
        self.assertEqual({item.data for item in good}, {first, second})
        self.assertEqual({tuple(tuple(part.values()) for part in item.extents) for item in good},
                         {tuple(pieces) for pieces in expected})

    def test_piece_that_starts_in_the_last_cluster_of_a_rebuilt_file(self):
        # The first file also fits 4096-byte clusters, but the real ones are smaller.
        first, second = png(3), png(4)
        image = Image(800, block=512)
        image.put(first, [(400, 16), (80, 999)])
        image.put(second, [(603, 9), (80 - 16 + -(-len(first) // 512), 999)])
        good = [item.data for item in self.attempts(image, block=4096)
                if item.status == VALIDATED]
        self.assertEqual(set(good), {first, second})

    def test_partition_that_is_not_aligned_to_the_block_grid(self):
        content = png(3)
        image = Image(100, phase=1536)
        expected = image.put(content, [(10, 4), (40, 9)])
        self.assert_rebuilt(self.attempts(image), content, expected)

    def test_last_cluster_is_followed_by_blank_space(self):
        # Off the block grid, the last cluster reaches into a block that is blank.
        def blank_after(image, extents):
            for _, start, length in extents:
                end = start + length
                image.data[end:image.offset(-(-(end - image.phase) // 4096) + 3)] = \
                    bytes(image.offset(-(-(end - image.phase) // 4096) + 3) - end)

        for phase in (0, 512, 1536, 3584):
            for content in (png(3), archive(4), archive(5, docx=True)):
                with self.subTest(phase=phase, kind=content[:4]):
                    image = Image(100, phase=phase)
                    expected = image.put(content, [(10, 2), (40, 99)])
                    blank_after(image, expected[-1:])
                    self.assert_rebuilt(self.attempts(image), content, expected)

    def test_every_position_of_the_break(self):
        # Chunk headers and stored CRCs fall on every side of a cluster edge.
        for idat in (4084, 4085, 4086, 4087, 4088, 4092, 4096, 1 << 20):
            content = png(4, 80, 90, idat)
            clusters = -(-len(content) // 4096)
            for cut in range(1, clusters):
                with self.subTest(idat=idat, cut=cut):
                    image = Image(40)
                    expected = image.put(content, [(20, cut), (4, 99)])
                    self.assert_rebuilt(self.attempts(image), content, expected)

    def interleave(self, first, second):
        """Store two files cluster by cluster, taking turns."""
        image = Image(60)
        one = image.put(first, [(n * 2, 1) for n in range(-(-len(first) // 4096))])
        two = image.put(second, [(n * 2 + 1, 1) for n in range(-(-len(second) // 4096))])
        return self.attempts(image), one, two

    def test_two_fragmented_files_of_the_same_type_are_not_mixed(self):
        # Same dimensions and chunk layout, and from the second cluster on every
        # chunk starts at a cluster boundary.  So each chunk of one file also has a
        # valid CRC in the other, and only the image data tells them apart.
        first, second = (png(seed, 100, 100, 4084, first=4051) for seed in (5, 6))
        attempts, one, two = self.interleave(first, second)
        good = {item.start_offset: item for item in attempts if item.status == VALIDATED}
        self.assertTrue(good.keys() == {0, 4096}, [item.reason for item in attempts])
        self.assertTrue(good[0].data == first and good[4096].data == second)
        self.assertEqual([tuple(extent.values()) for extent in good[0].extents], one)
        self.assertEqual([tuple(extent.values()) for extent in good[4096].extents], two)

    def test_interchangeable_files_are_not_reported(self):
        # The first cluster holds no image data, so either header fits either
        # image and all checksums match.  Nothing can prove which one is right.
        attempts, _, _ = self.interleave(*(
            png(seed, 100, 100, 4084, [(b"tEXt", noise(4051, seed))]) for seed in (5, 6)))
        self.assertEqual([(item.status, item.data) for item in attempts], [(INCONCLUSIVE, b"")] * 2)
        self.assertIn("ambiguous", attempts[0].reason)

    def test_missing_fragment_is_reported_and_never_filled_in(self):
        content = png(7)
        image = Image(100)
        image.put(content, [(10, 4), (40, 9)])
        lost = image.offset(41)
        image.data[lost:lost + 4096] = noise(4096, 1234)     # overwritten
        (attempt,) = self.attempts(image)
        self.assertEqual((attempt.status, attempt.data), (INCONCLUSIVE, b""))
        self.assertGreater(attempt.verified_bytes, 8192)
        self.assertIn("No stored fragment continues", attempt.reason)

    def test_unreadable_fragment_is_not_skipped(self):
        content = png(7)
        image = Image(100)
        image.put(content, [(10, 4), (40, 9)])
        gap = (image.offset(42), image.offset(43))
        (attempt,) = self.attempts(image, gaps=[gap])
        self.assertEqual((attempt.status, attempt.data), (INCONCLUSIVE, b""))

    def test_predictions_change_the_order_of_the_search_but_not_the_result(self):
        content = png(8)
        image = Image(100)
        expected = image.put(content, [(10, 4), (40, 9)])
        right = [image.offset(40 + n) for n in range(5)]
        wrong = [image.offset(n) for n in range(60, 90)]
        for preferred in ([], right, wrong):
            self.assert_rebuilt(self.attempts(image, preferred), content, expected)

    def test_ambiguous_ending_is_not_reported(self):
        # Two endings start at a cluster boundary and both give a valid file.
        body = png(9, 100, 100, 1 << 20)[:-12]
        text = b"tEXt" + noise(4096 - (len(body) + 12) % 4096, 1)
        body += (len(text) - 4).to_bytes(4, "big") + text + zlib.crc32(text).to_bytes(4, "big")
        self.assertEqual(len(body) % 4096, 0)
        end = b"\x00\x00\x00\x00IEND\xaeB`\x82"
        other = b"\x00\x00\x00\x04tEXtabcd" + zlib.crc32(b"tEXtabcd").to_bytes(4, "big") + end
        image = Image(60)
        image.put(body, [(5, 99)])
        for position, ending in ((30, end), (40, other)):
            image.data[image.offset(position):image.offset(position) + len(ending)] = ending
        attempts = self.attempts(image)
        self.assertEqual([item.status for item in attempts], [INCONCLUSIVE])
        self.assertIn("ambiguous", attempts[0].reason)

    def test_contiguous_and_already_recovered_files_are_not_reported_as_rebuilt(self):
        image = Image(60)
        image.put(png(10), [(5, 99)])
        self.assertEqual([item.status for item in self.attempts(image)], [CONTIGUOUS])
        self.assertEqual(self.attempts(image, recovered=[image.offset(5)]), [])

    def test_identical_copies_do_not_make_the_result_ambiguous(self):
        content = png(11)
        image = Image(100)
        expected = image.put(content, [(10, 4), (40, 9)])
        image.data[image.offset(70):image.offset(75)] = image.data[image.offset(40):image.offset(45)]
        self.assert_rebuilt(self.attempts(image), content, expected)

    def test_cancellation_and_time_limit(self):
        image = Image(100)
        image.put(png(12), [(10, 4), (40, 9)])
        with self.assertRaises(Cancelled):
            self.attempts(image, cancelled=lambda: True)
        (attempt,) = self.attempts(image, seconds=-1)
        self.assertEqual(attempt.status, INCONCLUSIVE)
        self.assertIn("search limit", attempt.reason)


class TestZip(ReconstructionCase):
    def test_archives_and_documents(self):
        for name, content, kind in (
            ("deflated", archive(1), "ZIP"),
            ("stored", archive(2, method=zipfile.ZIP_STORED), "ZIP"),
            ("data descriptors", archive(3, stream=True), "ZIP"),
            ("one large entry", archive(4, [90_000]), "ZIP"),
            ("document", archive(5, docx=True), "DOCX"),
        ):
            clusters = -(-len(content) // 4096)
            for cut in range(1, clusters):
                with self.subTest(name=name, cut=cut):
                    image = Image(80)
                    # The directory at the end has to stay in one piece.
                    expected = image.put(content, [(40, cut), (8, 99)])
                    directory = content.index(b"PK\x01\x02")
                    attempts = self.attempts(image)
                    if directory < cut * 4096 < len(content):
                        self.assertEqual([a.status for a in attempts], [INCONCLUSIVE])
                        continue
                    found = self.assert_rebuilt(attempts, content, expected)
                    self.assertEqual(found.kind, kind)

    def test_several_fragments(self):
        content = archive(6, [30_000] * 4)
        clusters = -(-len(content) // 4096)
        image = Image(100)
        expected = image.put(content, [(50, 4), (10, 5), (70, clusters)])
        self.assert_rebuilt(self.attempts(image), content, expected)

    def test_documents_from_the_same_template_are_not_mixed(self):
        # The first entry is identical, so its name and checksum prove nothing.
        first, second = (archive(7, [6000, 40_000], docx=True), archive(8, [6000, 40_000], docx=True))
        image = Image(100)
        image.put(first, [(10, 2), (50, 99)])
        image.put(second, [(12, 2), (70, 99)])
        good = [item.data for item in self.attempts(image) if item.status == VALIDATED]
        self.assertCountEqual(good, [first, second])

    def test_damaged_entry_is_rejected(self):
        content = archive(9)
        image = Image(80)
        image.put(content, [(40, 3), (8, 99)])
        image.data[image.offset(9) + 100] ^= 1
        attempts = self.attempts(image)
        self.assertEqual([(a.status, a.data) for a in attempts], [(INCONCLUSIVE, b"")])

    def test_only_selected_types_are_rebuilt(self):
        image = Image(80)
        image.put(archive(10), [(40, 3), (8, 99)])
        self.assertEqual([a.status for a in self.attempts(image, types=("DOCX",))], [INCONCLUSIVE])
        self.assertEqual(self.attempts(image, types=("PNG",)), [])


class TestRandomLayouts(ReconstructionCase):
    def test_no_wrong_file_is_ever_produced(self):
        rebuilt = 0
        for seed in range(60):
            pick = random.Random(seed)
            image, originals, position = Image(150, seed), [], 0
            for number in range(3):
                content = pick.choice((png, archive))(seed * 10 + number)
                clusters = -(-len(content) // 4096)
                cut = pick.randint(1, clusters - 1)
                first, second = position, position + cut + pick.randint(1, 9)
                if pick.random() < 0.5:     # later part first
                    first, second = second + clusters, second
                image.put(content, [(first, cut), (second, 99)])
                position += 48
                originals.append(content)
            for item in self.attempts(image):
                if item.status == VALIDATED:
                    self.assertIn(item.data, originals)
                    rebuilt += 1
        self.assertGreater(rebuilt, 160)      # of 180; a break in a directory is not supported


class TestValidation(unittest.TestCase):
    def test_png(self):
        content = png(1)
        self.assertTrue(validation.validate_png(content).ok)
        swapped = bytearray(content)
        # Exchange two complete chunks: every CRC still matches.
        chunk = 8192 + 12
        swapped[33:33 + chunk], swapped[33 + chunk:33 + 2 * chunk] = \
            content[33 + chunk:33 + 2 * chunk], content[33:33 + chunk]
        for broken in (swapped, content[:-1], content + b"x", content[:-20],
                       content[:33 + chunk] + content[33 + 2 * chunk:]):
            result = validation.validate_png(bytes(broken))
            self.assertFalse(result.ok)
            self.assertTrue(result.reason)

    def test_png_formats(self):
        from io import BytesIO

        from PIL import Image as Pillow

        for mode in ("1", "L", "P", "RGB", "RGBA", "LA", "I;16"):
            out = BytesIO()
            Pillow.new(mode, (37, 23)).save(out, "PNG")
            self.assertTrue(validation.validate_png(out.getvalue()).ok, mode)

    def test_large_uniform_png_is_decoded_completely(self):
        from io import BytesIO

        from PIL import Image as Pillow

        out = BytesIO()
        Pillow.new("RGB", (3000, 2000), "red").save(out, "PNG")
        self.assertTrue(validation.validate_png(out.getvalue()).ok)

    def test_zip(self):
        content = archive(1)
        self.assertEqual(validation.validate_zip(content)[:2], (True, "ZIP"))
        self.assertEqual(validation.validate_zip(archive(1, docx=True)).file_type, "DOCX")
        damaged = bytearray(content)
        damaged[200] ^= 1
        for broken in (bytes(damaged), content[:-1], content + b"x", b"x" + content):
            self.assertFalse(validation.validate_zip(broken).ok)

    def test_empty_directory_entries(self):
        from io import BytesIO

        out = BytesIO()
        with zipfile.ZipFile(out, "w") as target:
            target.writestr("folder/", b"")
            target.writestr("folder/a", b"abc")
        self.assertTrue(validation.validate_zip(out.getvalue()).ok)


@unittest.skipIf(np is None, "numpy is not installed")
class TestCrcArithmetic(unittest.TestCase):
    def test_shift(self):
        a, b = noise(1000, 1), noise(4099, 2)
        joined = crc_shift(zlib.crc32(a), len(b)) ^ zlib.crc32(b)
        self.assertEqual(joined, zlib.crc32(a + b))
        table = reconstruction._shift_table(len(b))
        crcs = np.array([zlib.crc32(a), 0, 0xFFFFFFFF], np.uint32)
        self.assertEqual(reconstruction._shift_all(table, crcs).tolist(),
                         [crc_shift(int(value), len(b)) for value in crcs])


if __name__ == "__main__":
    unittest.main()
