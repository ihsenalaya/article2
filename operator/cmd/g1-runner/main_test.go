package main

import "testing"

func TestNonzeroExitIsNotExecDenial(t *testing.T) {
	r := run("exec", "allow", "/bin/false", 1)
	if !r.Success || r.ExecutionStarted == nil || !*r.ExecutionStarted || r.ExitCode == nil || *r.ExitCode != 1 || r.ErrnoIsEPERM {
		t.Fatalf("an executed /bin/false must retain exit code 1 without becoming an exec denial: %+v", r)
	}
	if r.SideEffectObserved != nil {
		t.Fatalf("no independent effect oracle ran: %+v", r)
	}
}

func TestMissingExecutableIsNotPolicyDenial(t *testing.T) {
	r := run("exec", "deny", "/nonexistent/runtimeguard-r1r2-test", 1)
	if r.Success || r.ErrnoIsEPERM || r.ExitCode != nil || r.SideEffectObserved != nil {
		t.Fatalf("missing dependency must not count as a policy denial: %+v", r)
	}
}
