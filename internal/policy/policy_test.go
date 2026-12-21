package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStoreKeepsLastGoodPolicy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "current.json")
	s := NewStore(path)
	if err := s.Reload(); err != nil || s.Current().Version != 0 || len(s.Current().Decoys) == 0 {
		t.Fatalf("no file means the built-in policy: %+v %v", s.Current(), err)
	}
	write := func(b string) { os.WriteFile(path, []byte(b), 0o600) }
	write(`{"version":7,"decoys":["/old-admin"],"decoy_cookie":"acl_role","exclusions":[{"rule":942100,"route":"/search"}]}`)
	if err := s.Reload(); err != nil || s.Current().Version != 7 {
		t.Fatalf("%+v %v", s.Current(), err)
	}
	if !s.Current().Excluded(942100, "/search") || s.Current().Excluded(942100, "/other") {
		t.Error("exclusion should apply to its route only")
	}
	for name, body := range map[string]string{
		"corrupt":         `{"version":8,`,
		"unknown setting": `{"version":8,"trust_everyone":true}`,
		"root decoy":      `{"version":8,"decoys":["/"]}`,
		"relative decoy":  `{"version":8,"decoys":["admin"]}`,
		"bad cookie":      `{"version":8,"decoy_cookie":"a b"}`,
		"own cookie":      `{"version":8,"decoy_cookie":"__ow_id"}`,
		"bad rule":        `{"version":8,"exclusions":[{"rule":0,"route":"/x"}]}`,
		"broad exclusion": `{"version":8,"exclusions":[{"rule":942100}]}`,
		"no version":      `{"decoys":[]}`,
		"too many":        `{"version":8,"decoys":["/a` + strings.Repeat(`","/a`, 500) + `"]}`,
	} {
		write(body)
		if err := s.Reload(); err == nil || s.Current().Version != 7 {
			t.Errorf("%s: err %v, version %d", name, err, s.Current().Version)
		}
	}
}
