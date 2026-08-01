
# Aligned NAR format

The NAR writer's via an extension system have had support introduced for a new
specialized "aligned NAR" format.

This is a special case NAR file format designed to optimize for deduplicating
or block cloning filesystems (namely ZFS).

The ANAR format keeps the same essentially metadata as a NAR file, but radically
rearranges it with a focus on aligning the content to filesystem block boundaries.

| Relative Position                                                                            | Description                   |
|----------------------------------------------------------------------------------------------|-------------------------------|
| Byte 0                                                                                       | ANAR Magic String             |
| Alignment Byte Size * 1                                                                      | Start of file 1               |
| (File 1 size // alignment bytes) + ( (alignment bytes) // (File 1 size % alignment bytes) )  | Start of file 2               |
| ...                                                                                          | ...                           |
| File N size // alignment bytesj + ( (alignment bytes) // (File N size % alignment bytes) ) ) | Start of NAR metadata         |
| NAR Metadata Size                                                                              Offset of metadata start (uint64)               |                               |
| uint64 size                                                                                             | Alignment Size Bytes (uint64) |

The basic principle of this format is that block cloning generally only works 
with boundaries aligned to the underlying block size of the filesystem. For
example on ZFS this is 128 kb.

In addition to this, any packing of extraneous data into "free" space from
cloned blocks will cause the blocks to be copied and re-written, losing the
benefits of the block cloning.

To address both these issues, the ANAR format keeps the essential metadata
structures of a NAR file the same (i.e. the header entries ) but moves them
to the end of the file, and then aligns all included file content on the given
block size alignment boundaries.

This means that an ANAR file can be constructed by sequentially calling 
`FICLONERANGE` on the file contents, which block clones the files and thus
deduplicates them - it's also cheap as no data is copied.

The metadata of the ANAR while this is happening can be written to temporary file
on the same file system, and once all files have been written can also be appended
by `FICLONERANGE` to the end of the file in one operation.

For filesystems with relatively large stripe, this should efficiently keep the
variable part of the data - the metadata - together in one block, and by appending
to the end of the file an ANAR which is extended can simply keep adding aligned
blocks and re-attach a new metadata block.

The metadata block is simply a block of conventional NAR file headers without
included file content data, which is implicitly ordered from the start of the
file. This structure simplifies recovering a NAR file from an NAR file since
it can be simply read as conventional NAR data with an unconventional step
for looking up file data.

Two extra integers are added after the metadata block - the size of the metadata,
and the byte alignment size. These facilitate initializing a new reader: to read
an ANAR, the uint64 from the end is read to determine the alignment size, and then
the uint64 before it is read to determine the offset of the start of the NAR
metadata at the end of the file.

A reader then reads the NAR file as though it was a regular NAR from the offset
position to recover the file headers, and infers file content's position from
the total order - allow it to emit a regular NAR file.

Finally, the first byte - and thus first block of the file - contains the ANAR
magic string. This is included solely to allow distinguishing that a file *is*
an ANAR file by conventional tools, and implies that almost an entire block
could be wasted on just this header. The reason for this is that the header on
any deduplicating file system will be identical across *all* ANAR files and 
the block very compact - this string will compress down and deduplicate down
to a single block. Keeping this value as a fixed constant is also important
since it ensures the dynamically constructed NAR metadata can be appended in
a single operation at the end (and also simplifies decoder logic.)