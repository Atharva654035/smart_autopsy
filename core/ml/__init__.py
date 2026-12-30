"""Optional ML-assisted analysis of file fragments.

Independent of the conventional carving engine, and off by default.  Importing
this package does not import numpy or h5py: those are loaded only when an
analysis starts, and the application works without them.

    fifty_adapter        runs the pretrained FiFTy models
    fragment_store       keeps acquired blocks and their metadata on disk
    fragment_classifier  turns model output into labels and scores
    reconstruction       orders fragments using structural evidence
    validation           final check of a reconstructed file
    pipeline             background worker that ties these together
"""
