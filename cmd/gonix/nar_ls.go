package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"github.com/wrouesnel/go-nix/nar"
)

func newNARListCommand() *cobra.Command {
	c := &cobra.Command{
		Use:                   "ls [-R] ARCHIVE [PATH]",
		DisableFlagsInUseLine: false,
		Short:                 "Show information about a path inside a NAR file",
		Args:                  cobra.RangeArgs(1, 2),
		SilenceErrors:         true,
		SilenceUsage:          true,
	}
	recursive := c.Flags().BoolP("recursive", "R", false, "Whether to list recursively, or only the current level.")
	c.RunE = func(cmd *cobra.Command, args []string) error {
		fileArg := "/"
		if len(args) > 1 {
			fileArg = args[1]
		}
		return runNARList(cmd.OutOrStdout(), args[0], fileArg, *recursive)
	}
	return c
}

// headerLineString returns a one-line string describing a header.
func headerLineString(hdr *nar.Header) string {
	var sb strings.Builder

	sb.WriteString(hdr.FileInfo().Mode().String())
	sb.WriteString(" /")
	sb.WriteString(hdr.Path)

	// Show the size of regular files. Aligning it would mean
	// reading all the headers before printing any.
	if hdr.Mode.IsRegular() && hdr.Size > 0 {
		fmt.Fprintf(&sb, " (%d bytes)", hdr.Size)
	}
	if hdr.LinkTarget != "" {
		sb.WriteString(" -> ")
		sb.WriteString(hdr.LinkTarget)
	}
	sb.WriteString("\n")
	return sb.String()
}

// runNARList prints the object at file in the archive and,
// if it is a directory, its entries (or with recursive, all its descendants).
func runNARList(out io.Writer, archive string, file string, recursive bool) error {
	f, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer f.Close()

	w := bufio.NewWriter(out)
	target := archivePath(file)
	found := false
	nr := nar.NewReader(f)
	for {
		hdr, err := nr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}

		var rel string
		switch {
		case hdr.Path == target:
			found = true
		case target == "":
			rel = hdr.Path
		case strings.HasPrefix(hdr.Path, target+"/"):
			rel = hdr.Path[len(target)+1:]
		default:
			if found {
				// A NAR lists a directory's descendants together,
				// so the target's subtree is over.
				return finishList(w, found, file)
			}
			continue
		}
		if recursive || !strings.Contains(rel, "/") {
			w.WriteString(headerLineString(hdr))
		}
	}
	return finishList(w, found, file)
}

func finishList(w *bufio.Writer, found bool, file string) error {
	if err := w.Flush(); err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("%s: not found", file)
	}
	return nil
}
