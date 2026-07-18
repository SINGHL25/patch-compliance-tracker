"""Tests as claims about what the resolver must never get wrong.

Every one of these is a claim about a technician standing at a roadside cabinet
with a laptop and a shrinking maintenance window.
"""

import pytest

from pct.supersedence import (
    Decision,
    Severity,
    SupersedenceError,
    SupersedenceGraph,
    Update,
)


def u(uid, *, supersedes=(), severity=Severity.MODERATE, cves=(), reboot=True):
    return Update(
        uid, f"Update {uid}", severity, frozenset(supersedes), reboot, frozenset(cves)
    )


def rulings(graph):
    return {r.update_id: r.decision for r in graph.resolve()}


class TestChains:
    def test_a_simple_chain_approves_only_the_tip(self):
        # C supersedes B supersedes A. Only C gets installed.
        g = SupersedenceGraph([u("A"), u("B", supersedes=["A"]), u("C", supersedes=["B"])])
        assert rulings(g) == {
            "A": Decision.DECLINE,
            "B": Decision.DECLINE,
            "C": Decision.APPROVE,
        }

    def test_an_unrelated_update_stands_alone(self):
        g = SupersedenceGraph([u("A"), u("B", supersedes=["A"]), u("Z")])
        assert rulings(g)["Z"] == Decision.APPROVE

    def test_a_branch_approves_both_tips(self):
        # This is the case a version-number comparison gets wrong. B and C both
        # supersede A, neither supersedes the other. Both are current.
        g = SupersedenceGraph(
            [u("A"), u("B", supersedes=["A"]), u("C", supersedes=["A"])]
        )
        assert rulings(g) == {
            "A": Decision.DECLINE,
            "B": Decision.APPROVE,
            "C": Decision.APPROVE,
        }

    def test_a_merge_approves_the_single_tip(self):
        g = SupersedenceGraph([u("A"), u("B"), u("C", supersedes=["A", "B"])])
        assert rulings(g) == {
            "A": Decision.DECLINE,
            "B": Decision.DECLINE,
            "C": Decision.APPROVE,
        }

    def test_every_ruling_states_its_reason(self):
        g = SupersedenceGraph([u("A"), u("B", supersedes=["A"])])
        for r in g.resolve():
            assert r.reason
        declined = next(r for r in g.resolve() if r.decision is Decision.DECLINE)
        assert declined.superseded_by == ("B",)


class TestCatalogueIntegrity:
    def test_a_supersedence_cycle_is_refused_not_guessed_at(self):
        # A supersedes B supersedes A cannot be true. Answering anyway would
        # send someone to a cabinet on the basis of a corrupt catalogue.
        with pytest.raises(SupersedenceError, match="cycle"):
            SupersedenceGraph([u("A", supersedes=["B"]), u("B", supersedes=["A"])])

    def test_a_self_superseding_update_is_a_cycle(self):
        with pytest.raises(SupersedenceError, match="cycle"):
            SupersedenceGraph([u("A", supersedes=["A"])])

    def test_duplicate_ids_are_refused(self):
        with pytest.raises(SupersedenceError, match="duplicate"):
            SupersedenceGraph([u("A"), u("A")])

    def test_references_outside_the_synced_window_are_tolerated(self):
        # Real catalogues reach back further than your sync. Failing here would
        # mean the resolver never runs on real data.
        g = SupersedenceGraph([u("B", supersedes=["ANCIENT-UNKNOWN"])])
        assert rulings(g) == {"B": Decision.APPROVE}

    def test_an_empty_catalogue_is_not_an_error(self):
        assert SupersedenceGraph([]).resolve() == []


class TestInstallOrdering:
    def test_criticals_go_in_first(self):
        g = SupersedenceGraph(
            [
                u("LOW", severity=Severity.LOW),
                u("CRIT", severity=Severity.CRITICAL),
                u("IMP", severity=Severity.IMPORTANT),
            ]
        )
        assert [x.update_id for x in g.approved()] == ["CRIT", "IMP", "LOW"]

    def test_within_a_severity_no_reboot_patches_go_first(self):
        # Cheap to abandon if the window closes.
        g = SupersedenceGraph(
            [
                u("R", severity=Severity.CRITICAL, reboot=True),
                u("N", severity=Severity.CRITICAL, reboot=False),
            ]
        )
        assert [x.update_id for x in g.approved()] == ["N", "R"]

    def test_declined_updates_never_reach_the_install_set(self):
        g = SupersedenceGraph(
            [u("A", severity=Severity.CRITICAL), u("B", supersedes=["A"])]
        )
        assert [x.update_id for x in g.approved()] == ["B"]

    def test_reboot_count_drives_window_sizing(self):
        g = SupersedenceGraph([u("A", reboot=True), u("B", reboot=True), u("C", reboot=False)])
        assert g.reboots_required() == 2


class TestCveContinuity:
    def test_a_superseding_patch_carries_the_cve_forward(self):
        g = SupersedenceGraph(
            [
                u("A", cves=["CVE-2026-1111"]),
                u("B", supersedes=["A"], cves=["CVE-2026-1111", "CVE-2026-2222"]),
            ]
        )
        assert g.open_cves() == frozenset({"CVE-2026-1111", "CVE-2026-2222"})
        assert g.dropped_cves() == frozenset()

    def test_a_hole_in_the_chain_is_surfaced_not_swallowed(self):
        # B supersedes A but does not carry A's fix. Declining A leaves the
        # device vulnerable, and nobody is driving back out for three months.
        g = SupersedenceGraph(
            [
                u("A", cves=["CVE-2026-1111"]),
                u("B", supersedes=["A"], cves=["CVE-2026-2222"]),
            ]
        )
        assert g.dropped_cves() == frozenset({"CVE-2026-1111"})

    def test_a_healthy_catalogue_drops_nothing(self):
        g = SupersedenceGraph([u("A", cves=["CVE-1"]), u("B", cves=["CVE-2"])])
        assert g.dropped_cves() == frozenset()
