// ci-go-scope compares Go source without loading or executing the product.
// Only ordinary comments and a narrowly identified menu-copy surface may
// avoid runtime qualification. Everything else remains a functional change.
package main

import (
	"fmt"
	"go/ast"
	"go/doc"
	"go/parser"
	"go/scanner"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
)

type part struct {
	kind token.Token
	text string
}

type source struct {
	tokens []part
	labels []string
	valid  bool
}

func inspect(path string, menu, testFile bool) source {
	data, err := os.ReadFile(path)
	if err != nil {
		return source{}
	}
	fs := token.NewFileSet()
	flags := parser.ParseComments | parser.SkipObjectResolution
	if testFile {
		// go/doc uses object resolution for external-package examples.
		flags &^= parser.SkipObjectResolution
	}
	file, err := parser.ParseFile(fs, "source.go", data, flags)
	if err != nil {
		return source{}
	}
	for _, imp := range file.Imports {
		if name, _ := strconv.Unquote(imp.Path.Value); name == "C" {
			return source{} // cgo comments can be executable source.
		}
	}
	// Preserve the complete header if it contains build constraints.
	// A changed blank line can affect legacy constraint placement.
	header := string(data[:fs.Position(file.Package).Offset])
	mask := map[int]string{}
	labels := []string{}
	if menu {
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Name.Name != "menu" || fn.Recv == nil || len(fn.Recv.List) != 1 {
				continue
			}
			recv := fn.Recv.List[0]
			typ, ok := recv.Type.(*ast.Ident)
			if !ok || typ.Name != "operatorPresenter" || len(recv.Names) != 1 || recv.Names[0].Name != "p" {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "menuRow" {
					return true
				}
				id, ok := sel.X.(*ast.Ident)
				if !ok || id.Name != "p" {
					return true
				}
				for _, arg := range call.Args {
					lit, ok := arg.(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						continue
					}
					value, err := strconv.Unquote(lit.Value)
					if err != nil {
						continue
					}
					key, label, ok := strings.Cut(value, " ")
					// Safety/state-sensitive actions and warnings retain their
					// full validation. Only ordinary action captions are masked.
					switch key {
					case "1", "2", "3", "4", "6", "10", "11", "13", "14", "15", "16", "17", "18", "19", "a", "0", "q":
					default:
						continue
					}
					if !ok || strings.TrimSpace(label) != label || label == "" || strings.Contains(label, "  ") {
						continue
					}
					plain := true
					for _, ch := range label {
						if !unicode.IsPrint(ch) || (unicode.IsSpace(ch) && ch != ' ') {
							plain = false
						}
					}
					if !plain {
						continue
					}
					mask[fs.Position(lit.Pos()).Offset] = key
					labels = append(labels, label)
				}
				return true
			})
		}
	}
	tokens := []part{}
	if testFile {
		// The Go test loader itself uses doc.Examples. Bind the same
		// executable expectations, including an explicitly empty output,
		// unordered output and absence of output (example not run).
		// Ordinary explanatory comments remain eligible for token comparison.
		for _, example := range doc.Examples(file) {
			tokens = append(tokens, part{token.COMMENT,
				fmt.Sprintf("example:%q:%t:%t:%q", example.Name, example.EmptyOutput, example.Unordered, example.Output)})
		}
	}
	if strings.Contains(header, "//go:build") || strings.Contains(header, "// +build") {
		tokens = append(tokens, part{token.COMMENT, header})
	}
	var lex scanner.Scanner
	f := token.NewFileSet().AddFile("source.go", -1, len(data))
	lex.Init(f, data, nil, scanner.ScanComments)
	for {
		pos, kind, value := lex.Scan()
		if kind == token.EOF {
			break
		}
		if kind == token.COMMENT {
			// Only conventional explanatory line comments are ignored.
			// Block comments, compiler/tool directives, and legacy build
			// constraints are never treated as harmless text changes.
			if strings.HasPrefix(value, "// ") &&
				!strings.HasPrefix(value, "// +") &&
				!strings.HasPrefix(value, "//go:") {
				continue
			}
			if strings.HasPrefix(value, "//go:build ") && f.Offset(pos) < len(header) {
				// Header bytes above bind the actual build constraint.
				continue
			}
			return source{}
		}
		if key, ok := mask[f.Offset(pos)]; ok {
			value = "menu-copy:" + key
		}
		tokens = append(tokens, part{kind, value})
	}
	return source{tokens, labels, lex.ErrorCount == 0}
}

func classify(old, new string, menu, testFile bool) string {
	a, b := inspect(old, menu, testFile), inspect(new, menu, testFile)
	if !a.valid || !b.valid || len(a.tokens) != len(b.tokens) || len(a.labels) != len(b.labels) {
		return "functional"
	}
	for i, t := range a.tokens {
		if t != b.tokens[i] {
			return "functional"
		}
	}
	layout := false
	for i, label := range a.labels {
		if label == b.labels[i] {
			continue
		}
		// Equal or shorter corresponding words cannot add wrapped rows.
		// Other captions need only a focused presentation/layout test.
		if strings.IndexFunc(label+b.labels[i], func(ch rune) bool { return ch > 126 }) >= 0 {
			layout = true // Unicode display width needs the terminal check.
		}
		before, after := strings.Fields(label), strings.Fields(b.labels[i])
		if len(before) != len(after) {
			layout = true
			continue
		}
		for j, word := range after {
			if len(word) > len(before[j]) {
				layout = true
			}
		}
	}
	if layout {
		return "layout"
	}
	return "nonfunctional"
}

func main() {
	if len(os.Args) < 2 || os.Args[1] != "--" || (len(os.Args)-2)%3 != 0 {
		os.Exit(2)
	}
	for i := 2; i < len(os.Args); i += 3 {
		path := filepath.ToSlash(os.Args[i])
		fmt.Println(classify(os.Args[i+1], os.Args[i+2],
			path == "cmd/server-connect/operator_ui.go", strings.HasSuffix(path, "_test.go")))
	}
}
