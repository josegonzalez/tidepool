package agent

// maxProcRead is the most the agent reads of a process's file in /proc.
// What it looks for is at the start of each.
const maxProcRead = 4 << 10

// readProc reads the start of the file name, such as cmdline or status,
// of the process pid. A process's owner chooses how long some of them
// are: a command line can be made any range of the process's memory, with
// prctl(PR_SET_MM_MAP), and status lists every group. So each is read
// through this, never whole.
func readProc(sys System, pid, name string) ([]byte, error) {
	return sys.ReadFileMax(procDir+"/"+pid+"/"+name, maxProcRead)
}
