//go:build !windows

package psiphon

import "os/exec"

func hideWindow(*exec.Cmd) {}
