package db

import (
	"fmt"
	"strings"
	"testing"
)

// runRetest drives one retest session to its terminal state with the given
// staged verdict, using the same calls the server makes, and returns its ID.
func runRetest(t *testing.T, d *DB, fid int64, verdict, summary, finish string) int64 {
	t.Helper()
	ctx := t.Context()
	r, c, _, err := d.CreateFindingRetest(ctx, fid, "")
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := d.StartFindingRetest(ctx, r.ID); err != nil || !ok {
		t.Fatalf("start retest: ok=%v err=%v", ok, err)
	}
	if verdict != "" {
		if err := d.RecordFindingRetestResult(ctx, c.ID, verdict, summary, "retest evidence"); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.FinishFindingRetest(r.ID, finish, ""); err != nil {
		t.Fatal(err)
	}
	return r.ID
}

func verificationOf(t *testing.T, d *DB, fid int64) (status string, poe int, note string) {
	t.Helper()
	if err := d.QueryRow(`SELECT verification_status, poe_level, verification_note FROM findings WHERE id=$1`, fid).
		Scan(&status, &poe, &note); err != nil {
		t.Fatal(err)
	}
	return
}

func bindSnapshot(t *testing.T, d *DB, fid int64, id, rawURL string, status int) {
	t.Helper()
	if _, err := d.Exec(`INSERT INTO traffic_evidence_snapshots
		(id,source_traffic_id,captured_at,url,method,status,req_head,resp_head,req_hash,resp_hash,req_len,resp_len)
		VALUES ($1,$1,0,$2,'GET',$3,'','','','',0,0)
		ON CONFLICT (id) DO NOTHING`, id, rawURL, status); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO finding_traffic_bindings(finding_id,snapshot_id,role,position)
		VALUES ($1,$2,'proof',0) ON CONFLICT (finding_id,snapshot_id) DO NOTHING`, fid, id); err != nil {
		t.Fatal(err)
	}
}

func bindRetestProof(t *testing.T, d *DB, fid int64) {
	t.Helper()
	bindSnapshot(t, d, fid, fmt.Sprintf("retest-proof-%d", fid), "https://target.example/proof", 200)
}

func TestRetestReproducedVerifiesUnverifiedFinding(t *testing.T) {
	d, fid := retestDB(t)
	bindRetestProof(t, d, fid)
	runRetest(t, d, fid, "reproduced", "still exploitable with the original PoC", "completed")
	status, _, note := verificationOf(t, d, fid)
	if status != VerificationVerified || !strings.Contains(note, "retest") || !strings.Contains(note, "reproduced") {
		t.Fatalf("verification after reproduced: status=%s note=%q", status, note)
	}
}

func TestRetestDoesNotVerifyWithoutBoundProof(t *testing.T) {
	d, fid := retestDB(t)
	runRetest(t, d, fid, "reproduced", "still exploitable", "completed")
	status, _, note := verificationOf(t, d, fid)
	if status != VerificationUnverified || note != "" {
		t.Fatalf("unbound retest promoted finding: status=%s note=%q", status, note)
	}
}

func TestRetestFixedVerifiesAndKeepsFixedStatus(t *testing.T) {
	d, fid := retestDB(t)
	bindRetestProof(t, d, fid)
	runRetest(t, d, fid, "fixed", "payload now rejected, control still works", "completed")
	status, _, note := verificationOf(t, d, fid)
	if status != VerificationVerified || !strings.Contains(note, "retest") || !strings.Contains(note, "fixed") {
		t.Fatalf("verification after fixed: status=%s note=%q", status, note)
	}
	f, err := d.GetFinding(fid)
	if err != nil || f == nil {
		t.Fatalf("get finding: %v", err)
	}
	if f.Status != FindingFixed {
		t.Fatalf("human status after fixed retest = %q, want %q", f.Status, FindingFixed)
	}
}

func TestRetestInconclusiveDoesNotDowngradeVerified(t *testing.T) {
	d, fid := retestDB(t)
	if err := d.SetFindingVerification(fid, VerificationVerified, 3, ""); err != nil {
		t.Fatal(err)
	}
	runRetest(t, d, fid, "inconclusive", "target unreachable from the retest session", "completed")
	status, poe, note := verificationOf(t, d, fid)
	if status != VerificationVerified || poe != 3 || note != "" {
		t.Fatalf("verified finding after inconclusive: status=%s poe=%d note=%q", status, poe, note)
	}
}

func TestRetestFailedOrStoppedLeavesVerificationUnchanged(t *testing.T) {
	for _, finish := range []string{"failed", "stopped"} {
		t.Run(finish, func(t *testing.T) {
			d, fid := retestDB(t)
			if err := d.SetFindingVerification(fid, VerificationNotAssessed, 3, "earlier note"); err != nil {
				t.Fatal(err)
			}
			// A verdict staged before the session was cut off must not count.
			runRetest(t, d, fid, "reproduced", "staged before interruption", finish)
			status, poe, note := verificationOf(t, d, fid)
			if status != VerificationNotAssessed || poe != 3 || note != "earlier note" {
				t.Fatalf("after %s: status=%s poe=%d note=%q", finish, status, poe, note)
			}
		})
	}
}

func TestRetestUpgradesFromNotAssessedAndBlocked(t *testing.T) {
	for _, from := range []string{VerificationNotAssessed, VerificationBlocked} {
		t.Run(from, func(t *testing.T) {
			d, fid := retestDB(t)
			bindRetestProof(t, d, fid)
			if err := d.SetFindingVerification(fid, from, 0, ""); err != nil {
				t.Fatal(err)
			}
			runRetest(t, d, fid, "reproduced", "reproduced on retest", "completed")
			if status, _, _ := verificationOf(t, d, fid); status != VerificationVerified {
				t.Fatalf("from %s after reproduced: status=%s", from, status)
			}
		})
	}
}

func TestCallbackReceiptIsStatusOnCallbackPath(t *testing.T) {
	if !CallbackReceipt("https://target.example/callback", 201) {
		t.Fatal("201 on /callback is a receipt")
	}
	if CallbackReceipt("https://target.example/callback", 200) {
		t.Fatal("200 on /callback is not a receipt status")
	}
	if CallbackReceipt("https://target.example/users", 201) {
		t.Fatal("201 on an ordinary path is not a callback receipt")
	}
	if got := ResponseStatus(0, "HTTP/1.1 202 Accepted\n"); got != 202 {
		t.Fatalf("header status = %d, want 202", got)
	}
}

func TestRetestDoesNotVerifyCallbackReceiptOnly(t *testing.T) {
	d, fid := retestDB(t)
	bindSnapshot(t, d, fid, fmt.Sprintf("retest-callback-%d", fid), "https://target.example/callback", 201)
	runRetest(t, d, fid, "reproduced", "callback said the payload was received", "completed")
	status, _, note := verificationOf(t, d, fid)
	if status != VerificationUnverified || note != "" {
		t.Fatalf("callback receipt promoted finding: status=%s note=%q", status, note)
	}
}

func TestRetestVerifiesWhenOrdinaryProofSitsBesideCallbackReceipt(t *testing.T) {
	d, fid := retestDB(t)
	bindSnapshot(t, d, fid, fmt.Sprintf("retest-callback-%d", fid), "https://target.example/callback", 201)
	bindRetestProof(t, d, fid)
	runRetest(t, d, fid, "reproduced", "still exploitable with the original PoC", "completed")
	status, _, note := verificationOf(t, d, fid)
	if status != VerificationVerified || !strings.Contains(note, "reproduced") {
		t.Fatalf("ordinary proof beside receipt: status=%s note=%q", status, note)
	}
}
