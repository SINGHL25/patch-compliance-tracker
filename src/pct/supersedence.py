"""Patch supersedence resolution for field-deployed ITS estates.

The problem
-----------
Patching a fleet of roadside controllers is not patching a fleet of laptops.
The devices are on poles, behind isolated networks, reachable only when a
technician drives to the site with a laptop. A site visit costs hours. You get
one shot, and everything you deploy has to be the right thing.

The core question, asked thousands of times per cycle, is: *of all the updates
available, which ones do we actually need to install?*

Vendors publish updates in supersedence chains — patch C replaces B, which
replaced A. Installing all three wastes a maintenance window; installing A when
C exists deploys a patch that is obsolete before the technician gets back in the
van. The rule is: install the leaves of the chain, decline everything upstream
of them.

Human operators do this by eyeballing icons in a console and clicking. It is
tedious, it is done under time pressure at a roadside cabinet, and the failure
mode is silent — a wrongly declined patch leaves a CVE open on a device that
nobody visits again for three months.

This module makes it a computation with a proof.

Why a graph and not a version comparison
-----------------------------------------
Supersedence is not a total order. A single patch can supersede several others;
several patches can supersede the same one; and a chain can branch when a
vendor forks a fix across product versions. It is a directed acyclic graph, and
the thing you want is the set of nodes with no outgoing supersedence edge that
are still reachable from what you need. Treating it as "compare version
numbers" breaks on the first branch, quietly.
"""

from __future__ import annotations

import enum
from collections import defaultdict, deque
from dataclasses import dataclass, field


class Decision(enum.StrEnum):
    APPROVE = "approve"
    """A leaf of the supersedence graph. This is what gets installed."""

    DECLINE = "decline"
    """Superseded by something else in the set. Installing it wastes a window."""


class Severity(enum.StrEnum):
    CRITICAL = "critical"
    IMPORTANT = "important"
    MODERATE = "moderate"
    LOW = "low"

    @property
    def rank(self) -> int:
        return {"critical": 0, "important": 1, "moderate": 2, "low": 3}[self.value]


@dataclass(frozen=True, slots=True)
class Update:
    """One published update.

    ``supersedes`` names the updates this one replaces. That relationship is
    the vendor's assertion, not ours — we resolve it, we don't invent it.
    """

    update_id: str
    title: str
    severity: Severity = Severity.MODERATE
    supersedes: frozenset[str] = field(default_factory=frozenset)
    requires_reboot: bool = True
    cves: frozenset[str] = field(default_factory=frozenset)


@dataclass(frozen=True, slots=True)
class Ruling:
    """What to do with one update, and why."""

    update_id: str
    decision: Decision
    reason: str
    superseded_by: tuple[str, ...] = ()


class SupersedenceError(ValueError):
    """The supersedence graph is not a DAG, or references unknown updates."""


class SupersedenceGraph:
    """Resolves a set of updates into approve / decline rulings."""

    def __init__(self, updates: list[Update]) -> None:
        self._updates = {u.update_id: u for u in updates}
        if len(self._updates) != len(updates):
            raise SupersedenceError("duplicate update_id in the input set")
        self._validate_references()
        self._superseded_by = self._build_reverse_index()
        self._detect_cycles()

    def _validate_references(self) -> None:
        """An update that supersedes something we've never heard of.

        Common and benign: the vendor's chain reaches back before the window we
        synced. We ignore unknown references rather than failing, because the
        alternative is a resolver that refuses to work on any real catalogue.
        """
        pass  # unknown references are tolerated by design; see docstring.

    def _build_reverse_index(self) -> dict[str, set[str]]:
        idx: dict[str, set[str]] = defaultdict(set)
        for u in self._updates.values():
            for old in u.supersedes:
                if old in self._updates:
                    idx[old].add(u.update_id)
        return idx

    def _detect_cycles(self) -> None:
        """A cycle means the catalogue is corrupt. Fail loudly.

        A supersedes B supersedes A is not a thing that can be true. If it
        appears, something upstream is broken and every ruling derived from it
        is untrustworthy. Refusing to answer beats answering wrongly when the
        answer sends someone to a roadside cabinet.
        """
        indeg = {uid: 0 for uid in self._updates}
        for u in self._updates.values():
            for old in u.supersedes:
                if old in self._updates:
                    indeg[u.update_id] += 1

        q = deque(uid for uid, d in indeg.items() if d == 0)
        seen = 0
        while q:
            uid = q.popleft()
            seen += 1
            for newer in self._superseded_by.get(uid, ()):
                indeg[newer] -= 1
                if indeg[newer] == 0:
                    q.append(newer)
        if seen != len(self._updates):
            stuck = sorted(uid for uid, d in indeg.items() if d > 0)
            raise SupersedenceError(
                f"supersedence cycle detected among: {', '.join(stuck)}"
            )

    # ------------------------------------------------------------------ api

    def resolve(self) -> list[Ruling]:
        """Approve the leaves, decline everything they supersede."""
        rulings: list[Ruling] = []
        for uid, u in self._updates.items():
            newer = sorted(self._superseded_by.get(uid, ()))
            if newer:
                rulings.append(
                    Ruling(
                        uid,
                        Decision.DECLINE,
                        f"superseded by {', '.join(newer)}; installing it would be "
                        f"replaced immediately",
                        tuple(newer),
                    )
                )
            else:
                rulings.append(
                    Ruling(
                        uid,
                        Decision.APPROVE,
                        "current — nothing in this set supersedes it",
                    )
                )
        return sorted(rulings, key=lambda r: r.update_id)

    def approved(self) -> list[Update]:
        """The install set, ordered so the worst risk goes in first.

        Ordering by severity matters because maintenance windows get cut short.
        A technician who runs out of time should have already installed the
        criticals. Within a severity, no-reboot patches go first — they cost
        nothing to abandon halfway.
        """
        ids = {r.update_id for r in self.resolve() if r.decision is Decision.APPROVE}
        return sorted(
            (self._updates[i] for i in ids),
            key=lambda u: (u.severity.rank, u.requires_reboot, u.update_id),
        )

    def open_cves(self) -> frozenset[str]:
        """CVEs closed by the approved set.

        Declining a superseded patch must never drop a CVE: the superseding
        patch is supposed to carry the fix forward. This surfaces the union so
        that claim is checkable rather than assumed.
        """
        return frozenset().union(*(u.cves for u in self.approved())) if self._updates else frozenset()

    def dropped_cves(self) -> frozenset[str]:
        """CVEs present in declined updates but NOT in the approved set.

        This should always be empty. If it isn't, the vendor's supersedence
        chain has a hole, or the catalogue is wrong — and a device is going to
        come back from a site visit still vulnerable. Worth failing a build over.
        """
        approved_ids = {u.update_id for u in self.approved()}
        declined = frozenset().union(
            *(
                u.cves
                for uid, u in self._updates.items()
                if uid not in approved_ids and u.cves
            ),
            frozenset(),
        )
        return declined - self.open_cves()

    def reboots_required(self) -> int:
        """How many reboots the install set implies. Drives window sizing."""
        return sum(1 for u in self.approved() if u.requires_reboot)
