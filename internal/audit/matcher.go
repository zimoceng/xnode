package audit

import (
	"bufio"
	"fmt"
	"log/slog"
	"os"
	"regexp"
	"strings"
)

const MaxRegexRules = 64

// RuleSpec describes a single named group of domain matching rules.
// Used both by the audit blocker and the DNS unlock router.
type RuleSpec struct {
	GroupID  int
	Name     string
	Domains  []string
	Suffixes []string
	Keywords []string
	Regexes  []string
	Files    []string
}

type trieNode struct {
	children map[string]*trieNode
	groupID  int // > 0 when this node terminates a suffix rule (lowest priority wins)
}

type keywordRule struct {
	substr  string
	groupID int
}

type regexRule struct {
	re      *regexp.Regexp
	groupID int
}

// DomainMatcher compiles multiple rule groups into a single-pass matcher:
//   - exact domain: O(1) hash map
//   - suffix domain: O(labels) reversed-label trie
//   - keyword: fast lowercased substring scan
//   - regex: bounded precompiled case-insensitive regex list (capped at MaxRegexRules)
//
// GroupIDs are 1-indexed; lower GroupID has higher precedence when multiple groups match.
type DomainMatcher struct {
	exact    map[string]int
	root     *trieNode
	keywords []keywordRule
	regexes  []regexRule
	empty    bool
}

// NewDomainMatcher compiles all groups strictly (returning error on invalid regex or unreadable file).
func NewDomainMatcher(specs []RuleSpec, logger *slog.Logger) (*DomainMatcher, error) {
	return newDomainMatcher(specs, logger, false)
}

// NewDomainMatcherLenient compiles all groups while skipping individual invalid regexes with a warning,
// ensuring one malformed PCRE rule from a remote panel never disables all other block rules (P1-12).
func NewDomainMatcherLenient(specs []RuleSpec, logger *slog.Logger) (*DomainMatcher, error) {
	return newDomainMatcher(specs, logger, true)
}

func newDomainMatcher(specs []RuleSpec, logger *slog.Logger, skipBadRegex bool) (*DomainMatcher, error) {
	m := &DomainMatcher{
		exact: make(map[string]int),
		root:  &trieNode{children: make(map[string]*trieNode)},
		empty: true,
	}

	addExact := func(dom string, gid int) {
		dom = normalizeDomain(dom)
		if dom == "" {
			return
		}
		if prev, ok := m.exact[dom]; !ok || gid < prev {
			m.exact[dom] = gid
		}
		m.empty = false
	}

	addSuffix := func(suf string, gid int) {
		suf = normalizeDomain(suf)
		for strings.HasPrefix(suf, "*.") || strings.HasPrefix(suf, "+.") || strings.HasPrefix(suf, ".") {
			suf = strings.TrimPrefix(suf, "*.")
			suf = strings.TrimPrefix(suf, "+.")
			suf = strings.TrimPrefix(suf, ".")
		}
		if suf == "" {
			return
		}
		labels := strings.Split(suf, ".")
		cur := m.root
		for i := len(labels) - 1; i >= 0; i-- {
			lbl := labels[i]
			if lbl == "" {
				continue
			}
			next, ok := cur.children[lbl]
			if !ok {
				next = &trieNode{children: make(map[string]*trieNode)}
				cur.children[lbl] = next
			}
			cur = next
		}
		if cur.groupID == 0 || gid < cur.groupID {
			cur.groupID = gid
		}
		m.empty = false
	}

	addKeyword := func(kw string, gid int) {
		kw = strings.ToLower(strings.TrimSpace(kw))
		if kw == "" {
			return
		}
		m.keywords = append(m.keywords, keywordRule{substr: kw, groupID: gid})
		m.empty = false
	}

	addRegex := func(pat string, gid int) error {
		pat = strings.TrimSpace(pat)
		if pat == "" {
			return nil
		}
		if len(m.regexes) >= MaxRegexRules {
			if logger != nil {
				logger.Warn("domain regex limit reached, skipping extra regex", "limit", MaxRegexRules, "pattern", pat)
			}
			return nil
		}
		// Match case-insensitively because domains are normalized to lowercase (P2-9).
		compiledPat := pat
		if !strings.HasPrefix(compiledPat, "(?i)") {
			compiledPat = "(?i)" + compiledPat
		}
		re, err := regexp.Compile(compiledPat)
		if err != nil {
			if skipBadRegex {
				if logger != nil {
					logger.Warn("skipping invalid domain regex rule", "pattern", pat, "err", err)
				}
				return nil
			}
			return fmt.Errorf("invalid domain regex %q: %w", pat, err)
		}
		m.regexes = append(m.regexes, regexRule{re: re, groupID: gid})
		m.empty = false
		return nil
	}

	for _, sp := range specs {
		gid := sp.GroupID
		if gid <= 0 {
			continue
		}
		for _, d := range sp.Domains {
			addExact(d, gid)
		}
		for _, s := range sp.Suffixes {
			addSuffix(s, gid)
		}
		for _, k := range sp.Keywords {
			addKeyword(k, gid)
		}
		for _, r := range sp.Regexes {
			if err := addRegex(r, gid); err != nil {
				return nil, err
			}
		}
		for _, fp := range sp.Files {
			if err := loadRuleFile(fp, gid, addExact, addSuffix, addKeyword, addRegex, logger); err != nil {
				return nil, err
			}
		}
	}

	return m, nil
}

// Match returns the winning GroupID (> 0) for domain, or 0 if no rule matches.
func (m *DomainMatcher) Match(domain string) int {
	if m == nil || m.empty {
		return 0
	}
	dom := normalizeDomain(domain)
	if dom == "" {
		return 0
	}

	best := 0
	consider := func(gid int) {
		if gid > 0 && (best == 0 || gid < best) {
			best = gid
		}
	}

	// 1. Exact hash lookup
	if gid, ok := m.exact[dom]; ok {
		consider(gid)
	}

	// 2. Reversed-label suffix trie lookup (matches both "example.com" and "a.b.example.com")
	labels := strings.Split(dom, ".")
	cur := m.root
	for i := len(labels) - 1; i >= 0; i-- {
		next, ok := cur.children[labels[i]]
		if !ok {
			break
		}
		cur = next
		if cur.groupID > 0 {
			consider(cur.groupID)
		}
	}

	// 3. Keyword rules (short-circuit if we already have best == 1)
	if best != 1 {
		for _, kw := range m.keywords {
			if best > 0 && kw.groupID >= best {
				continue
			}
			if strings.Contains(dom, kw.substr) {
				consider(kw.groupID)
			}
		}
	}

	// 4. Regex rules
	if best != 1 {
		for _, rr := range m.regexes {
			if best > 0 && rr.groupID >= best {
				continue
			}
			if rr.re.MatchString(dom) {
				consider(rr.groupID)
			}
		}
	}

	return best
}

// loadRuleFile parses plain domain lists AND Clash/Mihomo rule list syntax:
//   - "netflix.com", "+.netflix.com", "*.netflix.com", ".netflix.com" -> suffix
//   - "DOMAIN,api.openai.com" / "full:api.openai.com" -> exact
//   - "DOMAIN-SUFFIX,netflix.com" / "domain:netflix.com" -> suffix
//   - "DOMAIN-KEYWORD,abema" / "keyword:abema" -> keyword
//   - "DOMAIN-REGEX,..." / "regexp:..." -> regex (SplitN preserves commas inside {3,5} quantifiers!)
func loadRuleFile(
	path string,
	gid int,
	addExact func(string, int),
	addSuffix func(string, int),
	addKeyword func(string, int),
	addRegex func(string, int) error,
	logger *slog.Logger,
) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open rule_file %q: %w", path, err)
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") || strings.HasPrefix(line, ";") {
			continue
		}
		// Strip inline comments BEFORE stripping surrounding YAML quotes (P2-9).
		if idx := strings.Index(line, " #"); idx > 0 {
			line = strings.TrimSpace(line[:idx])
		}
		// Strip YAML list bullet "- " and surrounding quotes if copied from Clash YAML.
		line = strings.TrimPrefix(line, "- ")
		line = strings.Trim(strings.TrimSpace(line), `"'`)
		if line == "" {
			continue
		}

		// Handle Clash CSV style: TYPE,VALUE[,POLICY] using Cut first so DOMAIN-REGEX preserves commas!
		if kindRaw, rest, ok := strings.Cut(line, ","); ok {
			kind := strings.ToUpper(strings.TrimSpace(kindRaw))
			switch kind {
			case "DOMAIN":
				val, _, _ := strings.Cut(rest, ",")
				addExact(strings.Trim(strings.TrimSpace(val), `"'`), gid)
				continue
			case "DOMAIN-SUFFIX":
				val, _, _ := strings.Cut(rest, ",")
				addSuffix(strings.Trim(strings.TrimSpace(val), `"'`), gid)
				continue
			case "DOMAIN-KEYWORD":
				val, _, _ := strings.Cut(rest, ",")
				addKeyword(strings.Trim(strings.TrimSpace(val), `"'`), gid)
				continue
			case "DOMAIN-REGEX":
				// Preserve regex quantifiers like {3,5} while stripping trailing Clash policy (,REJECT / ,BLOCK / etc.) (M-6).
				val := StripClashRegexPolicy(rest)
				if err := addRegex(val, gid); err != nil {
					return fmt.Errorf("%s:%d: %w", path, lineNo, err)
				}
				continue
			case "IP-CIDR", "IP-CIDR6", "GEOIP", "SRC-IP-CIDR", "DST-PORT", "SRC-PORT", "PROCESS-NAME":
				if logger != nil {
					logger.Warn("skipping unsupported Clash rule entry", "file", path, "line", lineNo, "type", kind)
				}
				continue
			}
		}

		// Handle V2Ray/Xray prefix style
		lower := strings.ToLower(line)
		switch {
		case strings.HasPrefix(lower, "full:"):
			addExact(line[5:], gid)
		case strings.HasPrefix(lower, "domain:"):
			addSuffix(line[7:], gid)
		case strings.HasPrefix(lower, "keyword:"):
			addKeyword(line[8:], gid)
		case strings.HasPrefix(lower, "regexp:"):
			if err := addRegex(line[7:], gid); err != nil {
				return fmt.Errorf("%s:%d: %w", path, lineNo, err)
			}
		case strings.HasPrefix(line, "+.") || strings.HasPrefix(line, "*.") || strings.HasPrefix(line, "."):
			addSuffix(line, gid)
		default:
			// Plain domain like "netflix.com" -> suffix match (matches apex & subdomains).
			addSuffix(line, gid)
		}
	}
	return sc.Err()
}

// StripClashRegexPolicy strips trailing Clash action/option suffixes (e.g. ",REJECT", ",BLOCK",
// ",DIRECT", ",PROXY", ",NO-RESOLVE") from a DOMAIN-REGEX value without corrupting regex quantifiers
// such as "{3,5}" (M-6).
func StripClashRegexPolicy(s string) string {
	s = strings.TrimSpace(s)
	if idx := strings.LastIndexByte(s, ','); idx > 0 {
		tail := strings.Trim(strings.TrimSpace(s[idx+1:]), `"'`)
		if tail != "" && !strings.ContainsAny(tail, "{}[]()\\^$.*+?|") {
			switch strings.ToUpper(tail) {
			case "REJECT", "BLOCK", "DIRECT", "PROXY", "DROP", "NO-RESOLVE":
				return strings.Trim(strings.TrimSpace(s[:idx]), `"'`)
			}
		}
	}
	return strings.Trim(s, `"'`)
}

func normalizeDomain(d string) string {
	d = strings.ToLower(strings.TrimSpace(d))
	d = strings.TrimSuffix(d, ".")
	return d
}
