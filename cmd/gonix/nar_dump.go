package main

import (
	"bufio"
	"io"

	"github.com/spf13/cobra"
	"github.com/wrouesnel/go-nix/nar"
)

func newNARDumpCommand() *cobra.Command {
	c := &cobra.Command{
		Use:                   "dump PATH",
		DisableFlagsInUseLine: true,
		Short:                 "Serialise a path to stdout in NAR format",
		Args:                  cobra.ExactArgs(1),
		SilenceErrors:         true,
		SilenceUsage:          true,
	}
	c.RunE = func(cmd *cobra.Command, args []string) error {
		return runNARDump(cmd.OutOrStdout(), args[0])
	}
	return c
}

func runNARDump(out io.Writer, file string) error {
	w := bufio.NewWriter(out)

	err := nar.DumpPath(w, file)
	if err != nil {
		return err
	}

	return w.Flush()
}
