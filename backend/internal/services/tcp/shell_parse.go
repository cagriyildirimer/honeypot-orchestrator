package tcp

import (
	"errors"
	"strings"
)

// A small POSIX-shell subset: quoting, $VAR / ${VAR} / $? expansion,
// $(...) and `...` substitution, ~, globs, pipelines, ; && || &, and the
// redirections > >> < 2> 2>> 2>&1 &>. Enough for what attackers type and
// paste (dropper one-liners, recon chains), so the emulated shell reacts
// the way bash would instead of treating the whole line as one command.

type shWord struct {
	text string
	glob bool // unquoted * or ? present
}

type shToken struct {
	op   string // operator, or "" for a word
	word shWord
}

type shRedir struct {
	op     string // ">", ">>", "<", "2>", "2>>", "2>&1", "&>"
	target string
}

type shCmd struct {
	args   []shWord
	redirs []shRedir
}

type shPipeline struct {
	cmds []shCmd
}

type shItem struct {
	pipe shPipeline
	next string // ";", "&&", "||", "&" or "" for the last item
}

// shExpander resolves variables and command substitutions while lexing.
type shExpander interface {
	lookupVar(name string) string
	substitute(cmd string) string
	home() string
}

var errShUnterminated = errors.New("unexpected EOF while looking for matching quote")

const shMaxTokens = 2048

func isShNameStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isShNameChar(c byte) bool {
	return isShNameStart(c) || (c >= '0' && c <= '9')
}

// matchParen returns the index of the ')' closing the '(' at s[open].
func matchParen(s string, open int) int {
	depth := 0
	var quote byte
	for i := open; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			} else if c == '\\' && quote == '"' {
				i++
			}
		case c == '\'' || c == '"':
			quote = c
		case c == '\\':
			i++
		case c == '(':
			depth++
		case c == ')':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// expandDollar handles the text after a '$' at s[i] (s[i] == '$'). It
// returns the expansion and the index just past what was consumed.
func expandDollar(s string, i int, ex shExpander) (string, int) {
	if i+1 >= len(s) {
		return "$", i + 1
	}
	c := s[i+1]
	switch {
	case c == '(':
		end := matchParen(s, i+1)
		if end < 0 {
			return "", len(s)
		}
		return strings.TrimRight(ex.substitute(s[i+2:end]), "\n"), end + 1
	case c == '{':
		end := strings.IndexByte(s[i+2:], '}')
		if end < 0 {
			return "", len(s)
		}
		name := s[i+2 : i+2+end]
		if k := strings.IndexAny(name, ":-="); k >= 0 { // ${VAR:-default}
			val := ex.lookupVar(name[:k])
			if val == "" {
				val = strings.TrimLeft(name[k:], ":-=")
			}
			return val, i + 3 + end
		}
		return ex.lookupVar(name), i + 3 + end
	case c == '?' || c == '$' || c == '#' || c == '!' || (c >= '0' && c <= '9'):
		return ex.lookupVar(string(c)), i + 2
	case isShNameStart(c):
		j := i + 1
		for j < len(s) && isShNameChar(s[j]) {
			j++
		}
		return ex.lookupVar(s[i+1 : j]), j
	}
	return "$", i + 1
}

// rawDollarEnd returns the index just past the $-construct at s[i]
// without evaluating it.
func rawDollarEnd(s string, i int) int {
	if i+1 >= len(s) {
		return i + 1
	}
	c := s[i+1]
	switch {
	case c == '(':
		if end := matchParen(s, i+1); end >= 0 {
			return end + 1
		}
		return len(s)
	case c == '{':
		if end := strings.IndexByte(s[i+2:], '}'); end >= 0 {
			return i + 3 + end
		}
		return len(s)
	case c == '?' || c == '$' || c == '#' || c == '!' || (c >= '0' && c <= '9'):
		return i + 2
	case isShNameStart(c):
		j := i + 1
		for j < len(s) && isShNameChar(s[j]) {
			j++
		}
		return j
	}
	return i + 1
}

// lexShell splits a command line into words and operators. With a nil
// expander it only splits: each word keeps its raw source (quotes and $
// constructs intact) so it can be expanded later, when the command runs,
// as bash does (`cd /x; echo $?` must see cd's status). Expanding one raw
// word is lexShell(raw, ex).
func lexShell(s string, ex shExpander) ([]shToken, error) {
	raw := ex == nil
	var toks []shToken
	var cur strings.Builder
	inWord, glob := false, false

	endWord := func() {
		if inWord {
			toks = append(toks, shToken{word: shWord{text: cur.String(), glob: glob}})
		}
		cur.Reset()
		inWord, glob = false, false
	}
	op := func(o string) {
		endWord()
		toks = append(toks, shToken{op: o})
	}

	for i := 0; i < len(s); {
		if len(toks) > shMaxTokens {
			break
		}
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\r':
			endWord()
			i++
		case c == '\n':
			op(";")
			i++
		case c == '#' && !inWord:
			// Comment to end of line.
			for i < len(s) && s[i] != '\n' {
				i++
			}
		case strings.HasPrefix(s[i:], "&&"):
			op("&&")
			i += 2
		case strings.HasPrefix(s[i:], "||"):
			op("||")
			i += 2
		case strings.HasPrefix(s[i:], "&>"):
			op("&>")
			i += 2
		case strings.HasPrefix(s[i:], "2>&1") && !inWord:
			op("2>&1")
			i += 4
		case strings.HasPrefix(s[i:], "2>>") && !inWord:
			op("2>>")
			i += 3
		case strings.HasPrefix(s[i:], "2>") && !inWord:
			op("2>")
			i += 2
		case strings.HasPrefix(s[i:], ">>"):
			op(">>")
			i += 2
		case c == '>' || c == '<' || c == '|' || c == ';' || c == '&':
			op(string(c))
			i++
		case c == '\'':
			end := strings.IndexByte(s[i+1:], '\'')
			if end < 0 {
				return nil, errShUnterminated
			}
			if raw {
				cur.WriteString(s[i : i+2+end])
			} else {
				cur.WriteString(s[i+1 : i+1+end])
			}
			inWord = true
			i += end + 2
		case c == '"':
			inWord = true
			start := i
			i++
			closed := false
			for i < len(s) {
				d := s[i]
				if d == '"' {
					closed = true
					i++
					break
				}
				if raw {
					switch d {
					case '\\':
						i += 2
					case '$':
						i = rawDollarEnd(s, i)
					case '`':
						if end := strings.IndexByte(s[i+1:], '`'); end >= 0 {
							i += end + 2
						} else {
							i = len(s)
						}
					default:
						i++
					}
					continue
				}
				if d == '\\' && i+1 < len(s) && strings.IndexByte("\"\\$`", s[i+1]) >= 0 {
					cur.WriteByte(s[i+1])
					i += 2
					continue
				}
				if d == '$' {
					val, next := expandDollar(s, i, ex)
					cur.WriteString(val)
					i = next
					continue
				}
				if d == '`' {
					end := strings.IndexByte(s[i+1:], '`')
					if end < 0 {
						return nil, errShUnterminated
					}
					cur.WriteString(strings.TrimRight(ex.substitute(s[i+1:i+1+end]), "\n"))
					i += end + 2
					continue
				}
				cur.WriteByte(d)
				i++
			}
			if !closed {
				return nil, errShUnterminated
			}
			if raw {
				cur.WriteString(s[start:i])
			}
		case c == '\\' && raw:
			end := i + 2
			if end > len(s) {
				end = len(s)
			}
			cur.WriteString(s[i:end])
			inWord = true
			i = end
		case c == '\\':
			if i+1 < len(s) {
				if s[i+1] != '\n' {
					cur.WriteByte(s[i+1])
					inWord = true
				}
				i += 2
			} else {
				i++
			}
		case c == '$' && raw:
			next := rawDollarEnd(s, i)
			cur.WriteString(s[i:next])
			inWord = true
			i = next
		case c == '$':
			val, next := expandDollar(s, i, ex)
			cur.WriteString(val)
			inWord = true
			i = next
		case c == '`':
			end := strings.IndexByte(s[i+1:], '`')
			if end < 0 {
				return nil, errShUnterminated
			}
			if raw {
				cur.WriteString(s[i : i+2+end])
				inWord = true
				i += end + 2
				continue
			}
			cur.WriteString(strings.TrimRight(ex.substitute(s[i+1:i+1+end]), "\n"))
			inWord = true
			i += end + 2
		case c == '~' && !inWord && (i+1 == len(s) || s[i+1] == '/' || s[i+1] == ' '):
			if raw {
				cur.WriteByte('~')
			} else {
				cur.WriteString(ex.home())
			}
			inWord = true
			i++
		default:
			if c == '*' || c == '?' {
				glob = true
			}
			cur.WriteByte(c)
			inWord = true
			i++
		}
	}
	endWord()
	return toks, nil
}

var errShSyntax = errors.New("syntax error")

// parseShell turns tokens into a list of pipelines.
func parseShell(toks []shToken) ([]shItem, error) {
	var items []shItem
	var pipe shPipeline
	var cmd shCmd

	flushCmd := func() error {
		if len(cmd.args) == 0 && len(cmd.redirs) == 0 {
			return errShSyntax
		}
		pipe.cmds = append(pipe.cmds, cmd)
		cmd = shCmd{}
		return nil
	}
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		switch t.op {
		case "":
			cmd.args = append(cmd.args, t.word)
		case ">", ">>", "<", "2>", "2>>", "&>":
			if i+1 >= len(toks) || toks[i+1].op != "" {
				return nil, errShSyntax
			}
			cmd.redirs = append(cmd.redirs, shRedir{op: t.op, target: toks[i+1].word.text})
			i++
		case "2>&1":
			cmd.redirs = append(cmd.redirs, shRedir{op: t.op})
		case "|":
			if err := flushCmd(); err != nil {
				return nil, err
			}
		case ";", "&&", "||", "&":
			if len(cmd.args) == 0 && len(cmd.redirs) == 0 && len(pipe.cmds) == 0 {
				if t.op == ";" || t.op == "&" {
					continue // empty statement
				}
				return nil, errShSyntax
			}
			if err := flushCmd(); err != nil {
				return nil, err
			}
			items = append(items, shItem{pipe: pipe, next: t.op})
			pipe = shPipeline{}
		}
	}
	if len(cmd.args) > 0 || len(cmd.redirs) > 0 {
		pipe.cmds = append(pipe.cmds, cmd)
	} else if len(pipe.cmds) > 0 {
		return nil, errShSyntax // trailing |
	}
	if len(pipe.cmds) > 0 {
		items = append(items, shItem{pipe: pipe})
	} else if len(items) > 0 && (items[len(items)-1].next == "&&" || items[len(items)-1].next == "||") {
		return nil, errShSyntax
	}
	return items, nil
}
