package fixtures

import (
	"testing"

	"github.com/imadeddinedz/wirevcr/internal/friction"
	"github.com/imadeddinedz/wirevcr/internal/security"
	"github.com/imadeddinedz/wirevcr/internal/types"
)

func TestSecurityCorpusZeroFalsePositivesZeroMisses(t *testing.T) {
	corpus := SecurityCorpus()
	if len(corpus) != 30 {
		t.Fatalf("expected 30 security vectors, got %d", len(corpus))
	}
	policy := types.DefaultPolicy()
	for _, vec := range corpus {
		rep := security.InspectCassette(vec.Cassette, policy, vec.Lock)
		unsafe := !rep.Passed || len(rep.Findings) > 0 || len(rep.LockDrift) > 0
		if vec.ExpectUnsafe && !unsafe {
			t.Fatalf("[%s] expected security catch, got PASS with 0 findings", vec.ID)
		}
		if vec.ExpectUnsafe && vec.ExpectRuleCat != "" {
			matchedCat := false
			for _, f := range rep.Findings {
				if f.Category == vec.ExpectRuleCat {
					matchedCat = true
					break
				}
			}
			if !matchedCat {
				t.Fatalf("[%s] expected finding category %s, got %+v", vec.ID, vec.ExpectRuleCat, rep.Findings)
			}
		}
		if !vec.ExpectUnsafe && !rep.Passed {
			t.Fatalf("[%s] unexpected false positive on clean vector: %+v", vec.ID, rep.Findings)
		}
	}
}

func TestFrictionCorpusAccuracy(t *testing.T) {
	corpus := FrictionCorpus()
	if len(corpus) != 12 {
		t.Fatalf("expected 12 friction vectors, got %d", len(corpus))
	}
	for _, vec := range corpus {
		rep := friction.Analyze(vec.Cassette)
		if vec.ExpectFinding == "" {
			if len(rep.Findings) > 0 {
				t.Fatalf("[%s] false positive friction findings: %+v", vec.ID, rep.Findings)
			}
		} else {
			found := false
			for _, f := range rep.Findings {
				if f.Kind == vec.ExpectFinding {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("[%s] missing expected friction finding %s; got %+v", vec.ID, vec.ExpectFinding, rep.Findings)
			}
		}
		if rep.Score > vec.ExpectMaxScore {
			t.Fatalf("[%s] score %d exceeded ExpectMaxScore %d", vec.ID, rep.Score, vec.ExpectMaxScore)
		}
	}
}
