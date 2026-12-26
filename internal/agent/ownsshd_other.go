//go:build !linux

package agent

import "errors"

var errNoNetns = errors.New("network namespaces are Linux's alone")

// makeNet implements sshdHost.
func (kernel) makeNet(string) error { return errNoNetns }

// inNet implements sshdHost.
func (kernel) inNet(string, func() error) error { return errNoNetns }
