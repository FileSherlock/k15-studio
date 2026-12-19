package k15

// What this program does in Go is what these files of k15 and k15-arm do, as they are at
// these commits (on their repositories' main): the same bytes come out (the tests compare).
// Nothing of a checkout is used, and nothing is assembled: the systems are built into this
// program (systems/x86: k15's make systems at K15Commit; systems/: k15-arm's at ArmCommit;
// each with their SHA256SUMS), and what the tools do with them (k15's gen.py, pack.py,
// mkimage.py, made.py and mkdisk.py and the k15 tool's publish; k15-arm's efidisk.py and
// hz.sh) is done here in Go.
const (
	K15Commit = "bae3ca7" // 2026-12-19
	ArmCommit = "20ce054" // 2026-12-19

	// (what made says made the x86 systems: tools/repro.sh system MADE makes them again
	// from the source at this commit, with this assembler)
	K15Source        = "bae3ca7743ec7fdf634b5a088aa10d0ff24d5f46"
	SystemsAssembler = "NASM version 3.01"

	// (what made says made the ARM systems: make systems at this commit, with this assembler,
	// makes them again)
	ArmSource    = "20ce05400daa1a7529725e53b039a88a3ba2c9c3"
	ArmAssembler = "GNU assembler (GNU Binutils for Ubuntu) 2.46"
)
