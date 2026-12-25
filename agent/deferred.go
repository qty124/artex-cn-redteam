package agent

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

// deferredSystem builds an agent's system-prompt segments and cache boundary from
// its DeferredInfo. When globally-available MCP tools are present, their names + a
// "prefer core tools" instruction render into a <available-deferred-tools> block
// placed as the LAST system-prompt segment, with DynamicBoundary set so the whole
// (session-fixed) system prompt — including the block — is cached (design doc
// §2.1 / C1). Skill-gated MCP names are NOT in this block; they surface when their
// skill loads. With no global block the system prompt is the single session-fixed
// segment; boundary 1 (== len) keeps it cacheable instead of disabling the cache
// breakpoint entirely (#809: planner/mainagent/chat rebilled the whole prompt
// every round on instances without global MCP servers).
func deferredSystem(sysText string, def DeferredInfo) (system []string, boundary int) {
	sysText += def.FindingGuidance + def.SkillIndex + def.DNSLogGuidance + def.SSRFVerificationGuidance
	block := actool.RenderDeferredToolsBlock(def.GlobalNames)
	if block == "" {
		s := []string{sysText}
		return s, len(s)
	}
	system = []string{sysText, block}
	boundary = len(system) // b >= len → whole system prompt cached (SDK guard)
	return system, boundary
}

// skillIndexMax bounds the rendered skill index. Each entry is a name plus a
// short purpose line: a names-only index tells the agent which skills exist but
// not when to reach for one, which is why the index was almost never used (86
// invocations across every task so far). The bound still exists so an agent with
// a hundred skills cannot push its own instructions out of the prompt.
const skillIndexMax = 3200

// skillDescMax truncates each description to its leading clause. A skill
// description names the trigger ("when the task is X, call this"); the rest of
// it is detail the agent gets from the skill itself when it loads it.
const skillDescMax = 90

// SkillEntry is one line of the skill index: the name the Skill tool takes and
// the description its SKILL.md declares.
type SkillEntry struct {
	Name        string
	Description string
}

// firstSentence cuts a description down to what fits in n runes, preferring to
// stop at the first sentence or clause boundary so the result still reads as a
// purpose line rather than a truncated fragment.
func firstSentence(desc string, n int) string {
	desc = strings.TrimSpace(strings.ReplaceAll(desc, "\n", " "))
	r := []rune(desc)
	if len(r) <= n {
		return desc
	}
	cut := r[:n]
	for i, c := range cut {
		if c == '。' || c == '；' || c == '.' || c == ';' {
			if i >= n/3 { // do not cut on a boundary that leaves almost nothing
				return strings.TrimSpace(string(cut[:i+1]))
			}
		}
	}
	return strings.TrimSpace(string(cut)) + "…"
}

// SkillIndexBlock renders the agent's skills as a system-prompt block: one line
// per skill, "name — purpose". Names alone left the agent unable to tell which
// skill fits which job; the purpose line is what makes the index actionable.
func SkillIndexBlock(entries []SkillEntry) string {
	if len(entries) == 0 {
		return ""
	}
	sorted := append([]SkillEntry(nil), entries...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	var b strings.Builder
	shown := 0
	for _, e := range sorted {
		line := "- " + e.Name
		if d := firstSentence(e.Description, skillDescMax); d != "" {
			line += " — " + d
		}
		if b.Len()+len(line)+1 > skillIndexMax {
			break
		}
		if shown > 0 {
			b.WriteString("\n")
		}
		b.WriteString(line)
		shown++
	}
	tail := ""
	if hidden := len(sorted) - shown; hidden > 0 {
		tail = fmt.Sprintf("\n(+%d more, all listed in the Skill tool)", hidden)
	}
	return "\n\n**Skills available to you** — before hunting a class of weakness, invoke the matching skill with the Skill tool (`Skill {\"name\": \"<skill>\"}`) and follow its phases; where the skill and your own plan disagree, the skill wins. Each line below is `name — when to use it`:\n" +
		b.String() + tail
}

// seedUnlockFromHistory replays prior Skill() invocations in the conversation so
// their skill-gated MCPs are re-unlocked on a resumed session (design doc C2). The
// main agent builds a fresh session each turn; its in-memory unlock set would
// otherwise reset, leaving the model able to see a skill-revealed tool name yet
// unable to call it. No-op when unlockSkill is nil (no deferred tools).
func seedUnlockFromHistory(msgs []llm.Message, unlockSkill func(string)) {
	if unlockSkill == nil {
		return
	}
	for _, m := range msgs {
		for _, b := range m.ToolUses() {
			if b.Name != "Skill" {
				continue
			}
			var in struct {
				Name string `json:"name"`
			}
			if json.Unmarshal(b.Input, &in) == nil && in.Name != "" {
				unlockSkill(in.Name)
			}
		}
	}
}
