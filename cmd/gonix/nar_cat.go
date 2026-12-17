package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"github.com/wrouesnel/go-nix/nar"
)

func newNARCatCommand() *cobra.Command {
	c := &cobra.Command{
		Use:                   "cat ARCHIVE FILE",
		DisableFlagsInUseLine: true,
		Short:                 "Print the contents of a file inside a NAR file",
		Args:                  cobra.ExactArgs(2),
		SilenceErrors:         true,
		SilenceUsage:          true,
	}
	c.RunE = func(cmd *cobra.Command, args []string) error {
		return runNARCat(cmd.OutOrStdout(), args[0], args[1])
	}
	return c
}

// archivePath converts a path given on the command line, such as "/bin/sh",
// "bin/sh" or "/", to a NAR path.
func archivePath(arg string) string {
	return strings.Trim(arg, "/")
}

func runNARCat(out io.Writer, archive string, file string) error {
	f, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer f.Close()

	want := archivePath(file)
	nr := nar.NewReader(f)
	for {
		hdr, err := nr.Next()
		if err == io.EOF {
			return fmt.Errorf("%s: not found in %s", file, archive)
		}
		if err != nil {
			return err
		}
		if hdr.Path == want {
			if !hdr.Mode.IsRegular() {
				return fmt.Errorf("%s: not a regular file", file)
			}
			_, err = io.Copy(out, nr)
			return err
		}
	}
}
