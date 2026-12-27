package agent

import (
	"fmt"
	"strings"
	"testing"
)

func TestSkillIndexBlock_ListsNamesAndRule(t *testing.T) {
	block := SkillIndexBlock([]SkillEntry{
		{Name: "web-authz-testing", Description: "when testing authorization boundaries"},
		{Name: "api-recon", Description: "when collecting a site's API endpoints"},
		{Name: "pentest-injection-classes", Description: "when testing for injection"},
	})
	for _, want := range []string{"api-recon", "pentest-injection-classes", "web-authz-testing"} {
		if !strings.Contains(block, want) {
			t.Fatalf("index misses %q:\n%s", want, block)
		}
	}
	// The names alone are not the point: a name the agent cannot match to a job
	// is a name it never invokes, which is why the index carried a purpose line.
	for _, want := range []string{"when collecting a site's API endpoints", "when testing authorization boundaries"} {
		if !strings.Contains(block, want) {
			t.Fatalf("index misses the purpose %q:\n%s", want, block)
		}
	}
	if !strings.Contains(block, "Skill tool") || !strings.Contains(block, `"<skill>"`) {
		t.Fatalf("index misses the invoke rule:\n%s", block)
	}
	if strings.Index(block, "api-recon") > strings.Index(block, "web-authz-testing") {
		t.Fatalf("names are not sorted:\n%s", block)
	}
}

func TestSkillIndexBlock_Empty(t *testing.T) {
	if got := SkillIndexBlock(nil); got != "" {
		t.Fatalf("no skills must render nothing, got %q", got)
	}
	// An agent without skills keeps its previous prompt byte-for-byte, and the
	// unchanged prompt is exactly what the cache breakpoint covers (#809).
	sys, boundary := deferredSystem("SYS", DeferredInfo{})
	if len(sys) != 1 || sys[0] != "SYS" || boundary != 1 {
		t.Fatalf("expected [SYS],1 — got %v,%d", sys, boundary)
	}
}

func TestSkillIndexBlock_Caps(t *testing.T) {
	var entries []SkillEntry
	for i := range 200 {
		entries = append(entries, SkillEntry{
			Name:        fmt.Sprintf("skill-with-a-long-name-%03d", i),
			Description: "a purpose line long enough to matter for the cap",
		})
	}
	block := SkillIndexBlock(entries)
	if !strings.Contains(block, "more, all listed in the Skill tool") {
		t.Fatalf("cap must announce the hidden names:\n%s", block)
	}
	if got := len(block); got > skillIndexMax+400 {
		t.Fatalf("block not bounded: %d bytes", got)
	}
	// The cap must cut on an entry boundary, never mid-name.
	for _, line := range strings.Split(block, "\n") {
		if !strings.HasPrefix(line, "- ") {
			continue
		}
		name := strings.TrimPrefix(line, "- ")
		if i := strings.Index(name, " — "); i >= 0 {
			name = name[:i]
		}
		if !strings.HasPrefix(name, "skill-with-a-long-name-") {
			t.Fatalf("cut mid-name: %q", name)
		}
	}
}

func TestSkillIndexBlock_TruncatesLongDescription(t *testing.T) {
	long := strings.Repeat("word ", 200)
	block := SkillIndexBlock([]SkillEntry{{Name: "x", Description: long}})
	if strings.Contains(block, strings.Repeat("word ", 60)) {
		t.Fatalf("description was not truncated:\n%s", block)
	}
	if !strings.Contains(block, "x — ") {
		t.Fatalf("name must still carry its purpose marker:\n%s", block)
	}
}

func TestDeferredSystem_IncludesSkillIndex(t *testing.T) {
	def := DeferredInfo{SkillIndex: SkillIndexBlock([]SkillEntry{{Name: "api-recon", Description: "when collecting endpoints"}})}
	sys, _ := deferredSystem("SYS", def)
	if !strings.Contains(sys[0], "api-recon") {
		t.Fatalf("skill index must reach the system prompt:\n%s", sys[0])
	}
}

// The cached-prefix path assembles the same text in two segments; the split must
// stay byte-identical to the unsplit prompt, index included, or sibling workers
// lose the shared prefix they are supposed to share.
func TestAssembleWorkerSystem_SkillIndexKeepsSplitIdentical(t *testing.T) {
	def := DeferredInfo{
		FindingGuidance: "\n\nGUIDANCE",
		SkillIndex: SkillIndexBlock([]SkillEntry{
			{Name: "api-recon", Description: "when collecting endpoints"},
			{Name: "web-authz-testing", Description: "when testing authorization"},
		}),
		GlobalNames: []string{"mcp__browser__navigate"},
	}
	unsplit, _ := deferredSystem("STATIC"+"\n\nDYN", def)
	split, boundary := assembleWorkerSystem("STATIC", "\n\nDYN", def, true)
	if boundary != 1 {
		t.Fatalf("boundary=%d want 1", boundary)
	}
	if got, want := strings.Join(split, "\n\n"), strings.Join(unsplit, "\n\n"); got != want {
		t.Fatalf("split prompt differs from unsplit:\n--- split\n%s\n--- unsplit\n%s", got, want)
	}
	if !strings.Contains(split[1], "api-recon") {
		t.Fatalf("index must land in the dynamic segment:\n%s", split[1])
	}
}
