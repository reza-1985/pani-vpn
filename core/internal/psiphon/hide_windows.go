package psiphon

import (
	"os/exec"
	"syscall"
)

// hideWindow keeps Psiphon from opening a console window on Windows.
func hideWindow(cmd *exec.Cmd) {
	const createNoWindow = 0x08000000
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
}
