package exectest

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// neverRun marks a line, or the one below it, that writes an executable
// file no test runs. The reason follows it.
const neverRun = "//exectest:never-run "

// TestProgramsAreWrittenSafely reads every test of the module, and fails
// for one that writes an executable file without Write.
func TestProgramsAreWrittenSafely(t *testing.T) {
	t.Parallel()
	root := filepath.Join("..", "..")
	files := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			if path != root && (strings.HasPrefix(name, ".") || name == "tmp" || name == "node_modules") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") || path == filepath.Join(root, "internal", "exectest", "exectest.go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		// Helper packages for tests have no _test.go name, and import
		// testing as the tests do.
		if !strings.HasSuffix(name, "_test.go") && !bytes.Contains(src, []byte(`"testing"`)) {
			return nil
		}
		files++
		found, err := unsafeWrites(path, src)
		for _, f := range found {
			t.Errorf("%s: a test that runs this file can fail with \"text file busy\"; write it with exectest.Write, or say `%s<reason>` when nothing runs it", f, neverRun)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 100 {
		t.Errorf("read %d files, so the check no longer finds the tests", files)
	}
}

// unsafeWrites returns the places in a Go file that write an executable
// file: os.WriteFile or os.OpenFile with such a mode, or os.Chmod to one
// for a path the same function writes. A mode that isn't a number is
// taken for one unless it is marked.
func unsafeWrites(name string, src []byte) ([]string, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, name, src, parser.ParseComments|parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	marked := map[int]bool{}
	for _, g := range file.Comments {
		for _, c := range g.List {
			if reason, ok := strings.CutPrefix(c.Text, neverRun); ok && strings.TrimSpace(reason) != "" {
				line := fset.Position(c.Pos()).Line
				marked[line], marked[line+1] = true, true
			}
		}
	}
	var out []string
	for _, decl := range file.Decls {
		var written []string
		ast.Inspect(decl, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) == 0 {
				return true
			}
			path, mode := types.ExprString(call.Args[0]), call.Args[len(call.Args)-1]
			switch types.ExprString(call.Fun) {
			case "os.Create":
				written = append(written, path)
				return true
			case "os.WriteFile", "os.OpenFile":
				written = append(written, path)
			case "os.Chmod":
				if !slices.Contains(written, path) {
					return true
				}
			default:
				return true
			}
			if line := fset.Position(call.Pos()).Line; executable(mode) && !marked[line] {
				out = append(out, fmt.Sprintf("%s:%d", name, line))
			}
			return true
		})
	}
	return out, nil
}

// executable reports whether a mode lets anyone run the file, which one
// that isn't a number may.
func executable(mode ast.Expr) bool {
	lit, ok := mode.(*ast.BasicLit)
	if !ok {
		return true
	}
	n, err := strconv.ParseUint(lit.Value, 0, 32)
	return err != nil || n&0o111 != 0
}

func TestUnsafeWrites(t *testing.T) {
	t.Parallel()
	for body, want := range map[string]string{
		`os.WriteFile(p, nil, 0o755)`:                                   "x.go:3",
		`os.WriteFile(p, nil, 0700)`:                                    "x.go:3",
		`os.WriteFile(p, nil, mode)`:                                    "x.go:3",
		`os.OpenFile(p, os.O_CREATE, 0o100)`:                            "x.go:3",
		"os.Create(p)\nos.Chmod(p, 0o755)":                              "x.go:4",
		"os.WriteFile(p, nil, 0o600)\nos.Chmod(p, 0o700)":               "x.go:4",
		"if err := os.WriteFile(p, nil, 0o755); a {\n}":                 "x.go:3",
		"os.WriteFile(p, nil, 0o755) //exectest:never-run":              "x.go:3",
		"os.WriteFile(p, nil, 0o600)":                                   "",
		"os.Create(p)\nos.Chmod(p, 0o600)":                              "",
		"os.Chmod(dir, 0o755)":                                          "",
		"m.WriteFile(p, nil, 0o755)":                                    "",
		"exectest.Write(t, p, script)":                                  "",
		"os.WriteFile(p, nil, 0o755) //exectest:never-run only listed":  "",
		"//exectest:never-run only listed\nos.WriteFile(p, nil, 0o755)": "",
	} {
		got, err := unsafeWrites("x.go", []byte("package x\nfunc f() {\n"+body+"\n}\n"))
		if err != nil || strings.Join(got, " ") != want {
			t.Errorf("%s: got %v, %v, want %q", body, got, err, want)
		}
	}
	if _, err := unsafeWrites("x.go", []byte("package")); err == nil {
		t.Error("read a file that isn't Go")
	}
}
