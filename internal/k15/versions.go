package k15

// What this program does in Go is what these files of k15 and k15-arm do, as they are at
// these commits (on their repositories' main): the same bytes come out (the tests compare).
// Nothing of a checkout is used, and nothing is assembled: the systems are built into this
// program (systems/x86: k15's make systems at K15Commit; systems/: k15-arm's at ArmCommit;
// each with their SHA256SUMS), and what the tools do with them (k15's gen.py, pack.py,
// mkimage.py, made.py and mkdisk.py and the k15 tool's publish; k15-arm's efidisk.py and
// hz.sh) is done here in Go.
const (
	K15Commit = "5227adf" // 2026-12-12
	ArmCommit = "0e0651a" // 2026-12-17

	// (what made says made the x86 systems: tools/repro.sh system MADE makes them again
	// from the source at this commit, with this assembler)
	K15Source        = "5227adfa639573904afe5ff2e6eed8759ddcb671"
	SystemsAssembler = "NASM version 3.01"

	// (what made says made the ARM systems: make systems at this commit, with this assembler,
	// makes them again)
	ArmSource    = "0e0651a81d199efe129b13be5b3e4c984be1607b"
	ArmAssembler = "GNU assembler (GNU Binutils for Ubuntu) 2.46"
)
