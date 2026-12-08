"""Focused oracle tests. VM executions used for the paper come from the RV32 driver."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from contract import manifest
from family import family_timeline
from oracle import EvidenceError


def released():
    identities = [(10+i, 3, i) for i in range(3)]
    events = []
    def row(kind, owner, **more):
        view, generation, slot = identities[owner]
        event = dict(kind=kind, mode="User", transaction=10, sequence=len(events)+1,
                     view=view, generation=generation, owner=None if kind == "UserToKernel" else slot, **more)
        events.append(event)
    def pages(allow):
        page = dict(object=7, view=11, generation=3, slot=1, perm=9)
        row("MemoryPublished", 1, pages=[page] if allow else [])
    row("UserToKernel", 0, call=1)
    pages(True)
    row("ContextInstalled", 1)
    row("UserToKernel", 1, call=1)
    row("UserToKernel", 2, call=7)
    row("UserToKernel", 2, call=2)
    pages(False)
    row("ContextInstalled", 1)
    row("UserToKernel", 1, call=8)
    row("UserToKernel", 1, call=2)
    row("UserToKernel", 0, call=2)
    return dict(observations=dict(vm=events), receipt=dict(transaction=10),
                source_pages=[dict(handle=7)])


class FamilyTests(unittest.TestCase):
    def test_only_focused_cases_select_lineage(self):
        spec = manifest("paper", "E02-FAMILY")
        self.assertEqual((len(spec["cases"]), len(spec["conditions"])), (6, 3))
        self.assertEqual({r["trace_level"] for r in spec["cases"]}, {"lineage"})
        self.assertFalse(spec["complete_matrix"])
        self.assertFalse(any(c.get("trace_level") for c in manifest()["cases"] if c["unit"] != "E02-FAMILY"))

    def test_resume_evidence_belongs_to_the_borrower_and_generation(self):
        sample = released()
        _, resume = family_timeline(dict(op=29), sample)
        self.assertEqual(resume["view"], 11)
        for mutation in ("missing-resume", "other-generation", "old-page", "wrong-final-view"):
            with self.subTest(mutation=mutation):
                x = deepcopy(sample)
                vm = x["observations"]["vm"]
                if mutation == "missing-resume":
                    del vm[7]
                elif mutation == "other-generation":
                    vm[7]["generation"] += 1
                elif mutation == "old-page":
                    vm[6]["pages"] = vm[1]["pages"]
                else:
                    vm[-1]["view"] = 11
                with self.assertRaises((EvidenceError, AssertionError)):
                    family_timeline(dict(op=29), x)
