#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Synthetic sequencer tests; no hosted driver or VM invocation."""
import copy
import importlib.util
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parent
def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/filename)
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);return mod

seq=load("sequence","kvm-paired-app-sequence.py")
fixture=load("fixture","test-kvm-paired-app-evidence.py")


class Fake:
    def __init__(self):
        self.pre,self.report=fixture.fixture()
        self.calls=[]
        self.fail=None
        self.finish_ok=True
    def prepare(self,ci):
        self.calls.append(("prepare",))
        if self.fail=="prepare":raise ValueError("synthetic preparation failure")
        return copy.deepcopy(self.pre)
    def trial(self,mode,block):
        self.calls.append((mode,block))
        if self.fail==(mode,block):raise ValueError("synthetic trial failure")
        source=self.report["warmups"] if block==0 else self.report["pairs"][block-1]
        return copy.deepcopy(source[mode])
    def finish(self):
        self.calls.append(("finish",))
        return self.finish_ok
    def abort(self):
        self.calls.append(("abort",))


class Cases(unittest.TestCase):
    def test_exact_order_and_rest(self):
        driver=Fake();rests=[]
        pre,report=seq.run_sequence(driver,fixture.CI,rests.append)
        expected=[("prepare",),("stock",0),("min",0)]
        expected.extend((mode,i+1) for i,order in enumerate(seq.evidence.ORDERS) for mode in order)
        expected.append(("finish",))
        self.assertEqual(driver.calls,expected)
        self.assertEqual(rests,[1]*14)
        self.assertEqual(pre,driver.pre)
        self.assertEqual(report,driver.report)

    def test_no_retry_after_failed_stage(self):
        for failure in ("prepare",("min",0),("stock",3)):
            with self.subTest(failure=failure):
                driver=Fake();driver.fail=failure
                with self.assertRaises(ValueError):seq.run_sequence(driver,fixture.CI,lambda _:None)
                self.assertEqual(driver.calls[-1],("abort",))
                self.assertNotIn(("finish",),driver.calls)
                if isinstance(failure,tuple):self.assertEqual(driver.calls.count(failure),1)

    def test_invalid_actual_evidence_stops_next_trial(self):
        driver=Fake()
        driver.report["warmups"]["stock"]["blocked_egress_attempts"]=1
        with self.assertRaises(ValueError):seq.run_sequence(driver,fixture.CI,lambda _:None)
        self.assertEqual(driver.calls,[("prepare",),("stock",0),("abort",)])

    def test_final_teardown_failure_no_complete_result(self):
        driver=Fake();driver.finish_ok=False
        with self.assertRaises(ValueError):seq.run_sequence(driver,fixture.CI,lambda _:None)
        self.assertEqual(driver.calls[-2:],[("finish",),("abort",)])

    def test_host_gate_refuses_local_environment(self):
        for env in ({},{"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"self-hosted",
                          "GITHUB_EVENT_NAME":"workflow_dispatch","IRONCELL_KVM_APP_PAIRED":"v1"}):
            with self.assertRaises(ValueError):seq.hosted_inputs(env)


if __name__=="__main__":
    unittest.main()
