package main

import (
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
)

// The unreal manifest drops every `Intermediate` folder (host build output) but keeps the precompiled rules
// assemblies that UnrealBuildTool needs in an installed engine. The test proves both sides.
func TestIncludeWinsOverExcludeOnlyForItsOwnPath(t *testing.T) {
	root := t.TempDir()
	files := []string{
		"Engine/Binaries/Linux/UnrealEditor",
		"Engine/Build/InstalledBuild.txt",
		"Engine/Intermediate/Build/BuildRules/UE5Rules.dll",
		"Engine/Intermediate/Build/BuildRules/UE5ProgramRules.dll",
		"Engine/Intermediate/Build/BuildRules/UE5RulesManifest.json",
		"Engine/Intermediate/Build/BuildRulesOld/x.dll", // sibling with the same name prefix: not under the include
		"Engine/Intermediate/Build/Linux/x.bin",
		"Engine/Intermediate/Build/note.txt", // a file in a folder above the include
		"Engine/Intermediate/UbtRuns/run.log",
		"Engine/Intermediate/top.txt",
		"Engine/Saved/Logs/a.log",
		"Other/Intermediate/Build/BuildRules/y.dll", // same tail, other root: not the include
	}
	for _, f := range files {
		p := filepath.Join(root, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mf := filepath.Join(t.TempDir(), "m.manifest")
	manifest := "exclude Intermediate\nexclude Saved\ninclude Engine/Intermediate/Build/BuildRules\nlayer binaries\nEngine/Binaries\nlayer rest\n.\n"
	if err := os.WriteFile(mf, []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	layers, rules := parseManifest(mf)
	assign(root, layers, rules)
	var kept []string
	for _, l := range layers {
		kept = append(kept, l.files...)
	}
	want := []string{
		"Engine/Binaries/Linux/UnrealEditor",
		"Engine/Build/InstalledBuild.txt",
		"Engine/Intermediate/Build/BuildRules/UE5ProgramRules.dll",
		"Engine/Intermediate/Build/BuildRules/UE5Rules.dll",
		"Engine/Intermediate/Build/BuildRules/UE5RulesManifest.json",
	}
	sort.Strings(kept)
	if !reflect.DeepEqual(kept, want) {
		t.Fatalf("kept files differ\n got: %v\nwant: %v", kept, want)
	}
}

func TestWithoutIncludeEveryIntermediatePathIsDropped(t *testing.T) {
	for _, rel := range []string{"Engine/Intermediate", "Engine/Intermediate/Build/BuildRules/UE5Rules.dll"} {
		if drop, _ := skipped(rel, false, &manifestRules{excludes: []string{"Intermediate"}}); !drop {
			t.Errorf("%s must be dropped with no include", rel)
		}
	}
}

func TestFoldersAboveAnIncludeAreEnteredAndSiblingsSkipped(t *testing.T) {
	if drop, skipDir := skipped("Engine/Intermediate/Build", true, &manifestRules{excludes: []string{"Intermediate"}, includes: []string{"Engine/Intermediate/Build/BuildRules"}}); drop != true || skipDir {
		t.Errorf("a folder above the include must be entered and not kept: drop=%v skipDir=%v", drop, skipDir)
	}
	if drop, skipDir := skipped("Engine/Intermediate/Build/Linux", true, &manifestRules{excludes: []string{"Intermediate"}, includes: []string{"Engine/Intermediate/Build/BuildRules"}}); !drop || !skipDir {
		t.Errorf("a sibling folder must be skipped whole: drop=%v skipDir=%v", drop, skipDir)
	}
}

func TestPathGlob(t *testing.T) {
	cases := []struct {
		glob, path string
		want       bool
	}{
		{"Engine/DerivedDataCache", "Engine/DerivedDataCache", true},
		{"Engine/DerivedDataCache", "Engine/DerivedDataCache/Compressed.ddp", true}, // a parent folder matches
		{"Engine/DerivedDataCache", "Engine/Source/Developer/DerivedDataCache/a.cpp", false},
		{"Engine/DerivedDataCache", "Engine/DerivedDataCacheX/a", false},
		{"Engine/DerivedDataCache", "Other/Engine/DerivedDataCache/a", false}, // anchored
		{"Engine/Intermediate/Build/{Android,LinuxArm64}", "Engine/Intermediate/Build/Android/a/x.o", true},
		{"Engine/Intermediate/Build/{Android,LinuxArm64}", "Engine/Intermediate/Build/LinuxArm64", true},
		{"Engine/Intermediate/Build/{Android,LinuxArm64}", "Engine/Intermediate/Build/Linux/x64/x.o", false},
		{"Engine/Plugins/**/Intermediate/Build/Android", "Engine/Plugins/A/B/Intermediate/Build/Android/x.o", true},
		{"Engine/Plugins/**/Intermediate/Build/Android", "Engine/Plugins/Intermediate/Build/Android/x.o", false},
		{"Engine/Plugins/**/Intermediate/Build/Android", "Engine/Source/Intermediate/Build/Android/x.o", false},
		{"**/__pycache__", "Engine/Plugins/A/__pycache__/x.pyc", true},
		{"Engine/*/Saved", "Engine/A/Saved/x", true},
		{"Engine/*/Saved", "Engine/A/B/Saved/x", false}, // * stays inside one name
		{"Engine/?aved", "Engine/Saved/x", true},
	}
	for _, c := range cases {
		g, err := newPathGlob(c.glob)
		if err != nil {
			t.Fatalf("%s: %v", c.glob, err)
		}
		if got := g.matches(c.path); got != c.want {
			t.Errorf("%s vs %s: got %v, want %v", c.glob, c.path, got, c.want)
		}
	}
	for _, bad := range []string{"", "/Engine/Saved", "Engine/Saved/", "Engine/../x", "Engine/{a,b", "Engine/a}"} {
		if _, err := newPathGlob(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

// A bare name excludes at every depth. That is what dropped the DerivedDataCache module sources; the test documents it so that
// nobody uses `exclude` where `exclude-path` is meant.
func TestBareExcludeMatchesAtEveryDepthButExcludePathDoesNot(t *testing.T) {
	bare := &manifestRules{excludes: []string{"DerivedDataCache"}}
	if drop, _ := skipped("Engine/Source/Developer/DerivedDataCache/DerivedDataCache.Build.cs", false, bare); !drop {
		t.Fatal("a bare exclude must match a folder of that name at any depth")
	}
	g, _ := newPathGlob("Engine/DerivedDataCache")
	anchored := &manifestRules{excludePaths: []*pathGlob{g}}
	if drop, _ := skipped("Engine/Source/Developer/DerivedDataCache/DerivedDataCache.Build.cs", false, anchored); drop {
		t.Fatal("an anchored exclude-path dropped the module source")
	}
	if drop, skipDir := skipped("Engine/DerivedDataCache", true, anchored); !drop || !skipDir {
		t.Fatal("the top-level folder must be skipped whole")
	}
}
