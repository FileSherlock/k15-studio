package k15

// What this program does in Go is what these files of k15 and k15-arm do, as they are at
// these commits (on their repositories' main): the same bytes come out (the tests compare).
// Nothing of a checkout is used, and nothing is assembled: the systems are built into this
// program (systems/x86: k15's make systems at K15Commit; systems/: k15-arm's at ArmCommit;
// each with their SHA256SUMS), and what the tools do with them (k15's gen.py, pack.py,
// mkimage.py, made.py and mkdisk.py and the k15 tool's publish; k15-arm's mkimage.py,
// efidisk.py and hz.sh) is done here in Go.
const (
	K15Commit = "3a9db8b" // 2026-12-12: the system/image split
	ArmCommit = "2dcaffb" // 2026-12-12: the systems with the defaults alone, made

	// (what made says made the x86 systems: tools/repro.sh system MADE makes them again
	// from the source at this commit, with this assembler)
	K15Source        = "3a9db8bd43a07f5c8cfae2d3221ef31fe33763c9"
	SystemsAssembler = "NASM version 3.01"

	// (what made says made the ARM systems: make systems at this commit, with this assembler,
	// makes them again)
	ArmSource    = "2dcaffb8dfaba5df1aa01d54eaf8c7f2f65b6332"
	ArmAssembler = "GNU assembler (GNU Binutils for Ubuntu) 2.46"
)
