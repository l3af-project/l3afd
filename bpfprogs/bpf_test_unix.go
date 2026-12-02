// Copyright Contributors to the L3AF Project.
// SPDX-License-Identifier: Apache-2.0
//
//go:build !WINDOWS
// +build !WINDOWS

package bpfprogs

import (
	"fmt"
	"net"
	"os"
	"testing"

	"github.com/l3af-project/l3afd/v2/models"

	"github.com/cilium/ebpf/link"
)

func GetTestNonexecutablePathName() string {
	return "/var/log/syslog"
}

func GetTestExecutablePathName() string {
	return "/bin/date"
}

func GetTestExecutablePath() string {
	return "/bin"
}

func GetTestExecutableName() string {
	return "date"
}

// assertExecutable checks for executable permissions
func assertExecutable(fPath string) error {
	info, err := os.Stat(fPath)
	if err != nil {
		return fmt.Errorf("could not stat file: %s with error: %w", fPath, err)
	}

	if (info.Mode()&os.ModePerm)&os.FileMode(executePerm) == 0 {
		return fmt.Errorf("file: %s, is not executable", fPath)
	}
	return nil
}

// Test_ifindexMatches tests ifindex comparison using the "lo" interface.
func Test_ifindexMatches(t *testing.T) {
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skip("no loopback interface available on this host")
	}

	tests := []struct {
		name        string
		linkIfindex uint32
		ifaceName   string
		want        bool
	}{
		{
			name:        "MatchingIfindex",
			linkIfindex: uint32(lo.Index),
			ifaceName:   "lo",
			want:        true,
		},
		{
			name:        "DriftedIfindex",
			linkIfindex: uint32(lo.Index) + 1000,
			ifaceName:   "lo",
			want:        false,
		},
		{
			name:        "UnknownInterfaceName",
			linkIfindex: uint32(lo.Index),
			ifaceName:   "nosuchif0",
			want:        false,
		},
		{
			name:        "ZeroIfindexIsMismatch",
			linkIfindex: 0,
			ifaceName:   "nosuchif0",
			want:        false,
		},
		{
			// Zero ifindex must be a mismatch even when the interface resolves.
			name:        "ZeroIfindexIsMismatchEvenWithValidIface",
			linkIfindex: 0,
			ifaceName:   "lo",
			want:        false,
		},
		{
			// No ifaceName to compare against - treated as attached.
			name:        "ZeroIfindexEmptyIfaceNameTreatedAsUnknown",
			linkIfindex: 0,
			ifaceName:   "",
			want:        true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ifindexMatches(tt.linkIfindex, tt.ifaceName); got != tt.want {
				t.Errorf("ifindexMatches(%d, %q) = %v, want %v", tt.linkIfindex, tt.ifaceName, got, tt.want)
			}
		})
	}
}

// Test_isAttachedToInterface covers the short-circuit paths: a nil Link or
// empty IfaceName is never reported as detached. The XDP/TCX branches need
// a kernel-backed link and must be verified on a Linux host with eBPF.
func Test_isAttachedToInterface(t *testing.T) {
	tests := []struct {
		name      string
		link      link.Link
		ifaceName string
		want      bool
	}{
		{
			name:      "NilLinkWithIfaceName",
			link:      nil,
			ifaceName: "eth0",
			want:      true,
		},
		{
			name:      "NilLinkNoIfaceName",
			link:      nil,
			ifaceName: "",
			want:      true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := &BPF{
				Program:   models.BPFProgram{Name: "testprog"},
				Link:      tt.link,
				IfaceName: tt.ifaceName,
			}
			if got := b.isAttachedToInterface(); got != tt.want {
				t.Errorf("BPF.isAttachedToInterface() = %v, want %v", got, tt.want)
			}
		})
	}
}
