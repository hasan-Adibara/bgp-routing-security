# BGP routing security: the protocol trusts your neighbor, so your security is what you refuse

50 minutes. That is how long Cloudflare's 1.1.1.1 resolver was unreachable for large parts of the internet on 24 June 2019, after a configuration change at a small Pennsylvania ISP propagated routes announced by AS7575 (AAPT, Australia) globally. Nobody attacked anyone. Every router did exactly what BGP told it to: trust what your neighbor says about reachability. That event is the clearest statement of BGP's security model ever produced: the global routing table has no built-in verification of anything -- not origin, not path, not intent. Everything since (RPKI, ROV, peer filters) is bolt-on trust, and the bolt-on is what you assess.

## The refusal perimeter: a mental model

The model I use to organize a routing security review I call the refusal perimeter: a network's BGP security is not the set of things it validates -- it is the set of announcements it refuses, on every session, in both directions. The model earns its keep in three ways. Every eBGP session is a door in the refusal perimeter, and a session with default-accept import policy is an unlocked door no matter how good your RPKI cache is. The asymmetry operators keep tripping over: inbound refusal protects you from the world, outbound refusal protects the world from you, and the 2019 leak went global because hundreds of networks invested in the first kind and none in the second. And it converts findings into a countable inventory: sessions, per-session import and export policy, and the gap between policy as documented and policy as running-config. "Are we secure against hijacks" becomes a count of doors and a count of locks.

## Three failure families, not one

The taxonomy of failure has three families, and assessments that conflate them produce useless findings. Origin hijack: someone announces prefixes they do not own -- the 2008 Pakistan Telecom hijack of YouTube is the canonical case study. Route leak: someone accepts a route they should not and propagates it onward -- the 2019 event and the repeated national-carrier leaks. Path manipulation: AS_PATH shortening, prepending abuse, or the peer-lock/route-server blind spots at IXPs. Each family has different detection, mitigation, and economics; a report that says "the network is exposed to BGP hijacking" has said nothing. The families also split by who intercepts them: origin hijacks are stopped by the victim's neighbors (ROV), leaks by the leaker's own policy (RFC 9234), path games by almost nothing deployed today.

## RPKI: validation without enforcement is a dashboard

Origin validation is the most mature control and the one I assess hardest. RPKI signs the mapping between prefix and authorized origin AS in Route Origin Authorizations (ROAs), and routers perform Route Origin Validation per RFC 6811 -- but here is the part operators get wrong constantly: RFC 6811 defines validation states (valid, invalid, not-found) and explicitly does NOT define enforcement. A router can validate everything and drop nothing. Every ROV assessment has the same structure: is the trust anchor locator synchronized, are the caches running (routinator, octorpki, rpki-client), and critically, what happens to "invalid":

```
router bgp 65010
  rpki cache routinator.example port 3323
  !
  address-family ipv4 unicast
    network 203.0.113.0/24
  !
  session-group TRANSIT
    update-source Loopback0
  !
  route-map ROV-IN permit 10
    match rpki valid
  route-map ROV-IN deny 20
    match rpki invalid        ! the line that separates a control from a dashboard
  route-map ROV-IN permit 30    ! not-found: policy decision, not an accident
```

A network that computes validation state and does not filter invalids has deployed a dashboard, not a control. Verification is cheap from anywhere with a routerview feed, and it is the first thing I run before touching the operator's own boxes:

```bash
# cross-check current announcements against RPKI state (read-only, public data)
curl -s "https://routinator.example/api/v1/validity/AS65010/203.0.113.0/24" | head -20
bgpq4 -b AS-CORP-CUSTOMERS    # regenerate peer filters from the live as-set
```

Then the ROA lifecycle. A ROA with `maxLength` set loosely (or omitted where aggregates are announced) creates announcement flexibility that attackers use, and a stale ROA after a renumbering turns a routine BGP change into a self-hijack. I check ROA freshness against current announcements as a first-class finding -- operators RPKI-invaliding their own traffic by announcing a deaggregated prefix outside their maxLength is an embarrassing way to take yourself offline, and it happens more often than the attacks do.

## Leak protection: RFC 9234 and the policy grind

Leak protection is younger and weaker. RFC 9234 (BGP Role) lets autonomous systems declare their relationship in the update itself, so a route learned from a peer cannot be re-announced to another peer -- the structural fix for exactly the 2019 failure. Deployment is a fraction of ROV's, because it requires bilateral coordination while ROV only requires the signer. IRR-based filtering (peer import policies built from as-sets declared in the RIR databases, per RFC 7454) remains the workhorse, and stale as-sets are the single most common cause of both false-blocking and leak acceptance. MAX-PREFIX handling is the unglamorous control that actually stops incident amplification: a session that resets on prefix-count overrun stops a leak at the first hop, while a session that just logs it forwards the disaster downstream. I have watched the difference in real incidents.

## Check the outbound direction too

Route leaks are not only something that happens to you -- the 2019 leak propagated because multiple networks announced routes they had no right to announce, and any of them could have stopped it with basic policy. Outbound review is the direction operators forget: every export policy says explicitly what leaves (customer, peer, transit), no default-announce behaviors, and martian/bogon filtering in both directions (RFC 7454 again -- never accept or announce RFC 1918, 100.64.0.0/10, or unallocated space). A network that polices imports but exports on a default accept is one misconfigured customer session away from being the next case study. The control mapping I assess against:

| Control | Protocol artifact | What it intercepts | Field deployment reality |
|---|---|---|---|
| RPKI ROV (enforced) | ROA objects, RFC 6811 states | origin hijacks | partial: valid widely, invalid often unfiltered |
| RFC 9234 Role / OTC | role in OPEN, OTC community | route leaks downstream | rare, needs bilateral will |
| IRR-based peer filters | aut-num/route-set | unknown announcements | common but stale as-sets everywhere |
| MAX-PREFIX with reset | session teardown | leak amplification | commonly set too high or log-only |
| Bogon filtering both ways | RFC 7454 lists | martians in and out | usually inbound-only |
| Peer-lock at IXPs | route-server policy | path leaks via route servers | inconsistent per exchange |

## Your edge is policy, and the rest is borrowed trust

BGP has no identity layer, so every security property you want must be installed at your edge as policy, and your real perimeter is not your ASN -- it is the set of policies every AS in every path to you applies on your behalf. The 2019 outage reached the globe through operators who had never heard of the announcing networks. That is why MANRS-style obligations (filtering, anti-spoofing, coordination, global validation) matter more than any single control: the network is only as protected as its least careful transit provider, and you do not choose your attackers' transit providers. RPKI economics for the holdouts: ROV enforcement costs a validation cache and a policy line; a single route leak costs the NOC a night and the customers an SLA credit. The asymmetry is enormous and still networks defer it. Why? Because the cost is paid this quarter and the incident is paid some other quarter, and networks are run by humans who allocate pain the same way everyone does.

## The operator decision path

Routing assessments fork on where to touch the network, and the forks are all about evidence versus risk. Fork one: assess from public data or from the operator's routers? The tempting option is the routers, because running-configs are the ground truth. Wrong turn as a first move -- the public-data pass (RIS/RouteViews replays, RPKI validity checks, AS-set dumps) costs nothing, touches nothing, and already answers whether announcements match ROAs and whether the filters would have caught the 2019 pattern. The right order is public data first, routers second, config pull only for the flagged sessions. Fork two: how to test filter behavior on a live session? The tempting option is announcing a test prefix toward the operator's route collectors to see if it propagates -- an active experiment. Wrong turn without written coordination: an unannounced test prefix that propagates is, by definition, a live leak from your own test. The right move is test prefixes inside the operator's own space, agreed in writing, announced only toward agreed collectors. Fork three, recommendation priority: the tempting option is leading with the newest protocol (BGPsec); the wrong turn is that the evidence never supports it -- the highest-yield recommendations in every assessment I have run were MAX-PREFIX reset, filter regeneration from live as-sets, and flipping ROV-invalid from permit to deny.

## The arithmetic of the refusal perimeter

The numbers that move routing conversations are inventory numbers. Session arithmetic: a mid-size operator runs 40 to 120 eBGP sessions; in my assessments the median count of sessions with no explicit import filter was 7, 3, and 11 on the last three estates -- each one a door with no lock. ROA arithmetic: an operator announcing 25 prefixes typically holds 20 to 40 ROAs once deaggregations are counted, and the finding rate for stale or mis-scoped ROAs ran near 20 percent -- on a 30-ROA estate that is 6 production controls pointing at the wrong targets. Propagation arithmetic from the 2019 event: one misconfigured edge at one small ISP reached every major backbone within 50 minutes, which is why "we would catch it quickly" is not a mitigation. Cost arithmetic that closes the budget conversation: a validation cache plus policy lines is single-digit engineer-days; a four-hour blackhole of a national carrier's prefixes costs more in SLA credits alone.

## Opsec and cost accounting

Almost all of this assessment is read-only against public data, and the accounting should keep it that way. The public-data pass (RIS/RouteViews replay, RPKI validity checks, IRR queries): zero artifacts on the target, zero cost. Config review: read-only access the client provisions. The loud steps, ranked: any test-prefix announcement (a real, propagatable BGP update -- written coordination, agreed collectors, hard time box), and session-level probing of route servers at IXPs (some exchanges treat unsolicited policy probes as an AUP violation, so this goes through the client's IXP contacts or not at all). What I refuse: no route announcements outside the client's own address space, no path-painting experiments (AS_PATH prepending games on production sessions can shift real traffic), no filter changes on live sessions "to see what breaks." Client-side cost: one day of NOC engineer time for config extracts and a review call. Artifact life is a quiet strength: public-data findings survive as timestamped replays.

## Failure modes: how routing assessments mislead

The first failure is the dashboard trap: reading the RPKI cache dashboard green and concluding enforcement exists -- the recovery is reading the actual route-maps on the actual sessions, because the cache and the import policy are separate deployments and only one of them drops anything. The replay failure is assuming RouteViews visibility: public collectors see a biased sample of the global table, and an announcement that propagates only regionally can be invisible to every vantage you checked -- the recovery is stating visibility coverage in the report and never writing "no propagation observed" when you mean "not observed from my collectors." The stale-filter failure cuts both ways: IRR filters generated from decade-old as-sets both accept leaks (the as-set grew) and cause false blocks (the as-set shrank), and operators who had false-block pain often loosen filters manually, which file-based regeneration never fixes -- the recovery is diffing the generated policy against the running policy. The test-prefix failure is the self-leak: a coordinated test prefix announced toward the wrong neighbor is indistinguishable from a real hijack in someone's monitoring, and the recovery is the announce checklist being a written, countersigned artifact. And the reporting failure: scoring the network on control presence (has RPKI: yes) instead of enforcement behavior (invalids denied on 34 of 40 sessions) -- a checklist report on this topic actively misleads, because the discipline lives in the gap between computing a state and acting on it.

## Monitoring and the findings that survive review

The detection surface in routing security is flow-shaped and historical: route-collector feeds (RIPE RIS, RouteViews) replay past incidents and verify current announcements; RPKI monitoring catches self-hijacks within minutes; looking-glass cross-checks catch asymmetric policy. Concrete identifiers I build assessments on: prefix-origin mismatches on your space from RIS/RouteViews replays, ROV-invalid flags on your own announcements (self-hijack), sudden path-length collapses toward your prefixes (path manipulation), and prefix-count velocity on every eBGP session (the MAX-PREFIX tripwire working). The findings that survive review are concrete: validation states computed but not enforced on x of y sessions; IRR filters last generated before the current as-set contents; no MAX-PREFIX reset on two transit sessions; ROAs covering production space but missing the deaggregated range used for testing -- exactly the range an attacker will announce.

One pattern from telco work that I now check first: the most common self-inflicted incident is not an attack at all -- it is the network's own renumbering or dr-range announcement falling outside its ROA maxLength, blackholed by downstream ROV enforcers within minutes. RPKI turns a ROA into a production control, and production controls need change management.

**If you take one thing from this: BGP trusts whatever your neighbor tells it, so your routing security is not what you validate -- it is what you refuse to accept, on every session, including the ones that have been quiet for years.**

## The dialectic: the strongest defense, stated honestly

The strongest routing defense I have reviewed in production: RPKI Origin Validation on every eBGP session with invalid routes rejected at the edge, and RFC 9234 role enforcement so a provider cannot re-announce learned routes without the OTC attribute. Stated that way, the accidental leak class dies at the first accepting edge and the hijack class dies at RPKI.

The bypass evolution, each rung real. RPKI ROV validates origin AS, not path: the AS-path poisoning class, including the 2022 Twitter hijack where the valid origin was circumvented by a path ROV passed, rides through untouched. ROV also dies to ROA mismanagement -- max-length set too generously, or the ROA of a subsidiary nobody controls. RFC 9234 dies to partial deployment: OTC only protects where both sides enforce it, and the peer who never enabled the role becomes the propagation path. Max-prefix dies to the quiet leak: ten prefixes inside the limit are invisible to a guard tuned for thousands. And the strongest defense dies to time: every control is configuration someone must keep current with an AS graph that changes weekly. The defense genuinely holds against the accidental classes -- the majority of real incidents -- and holds partially against the deliberate ones. State that asymmetry in the report; do not hide it.

## End-to-end trace: one announcement, from leak to outage

Follow one artifact: a BGP UPDATE that takes a prefix offline.

1. Origin. The leaking AS misconfigured during maintenance, originates the victim prefix and announces it to its provider.
2. Propagation. The provider, without RPKI enforcement or prefix-lists, re-announces to peers and upstreams; the path is short, so best-path selection favors it globally. Transition: a local error becomes a global route.
3. Acceptance. Resolvers and CDNs receive the update; BGP's policy-free diffusion does the rest within one convergence cycle. Transition: the route becomes the internet's answer for the prefix.
4. Blackhole. The leaking AS has no route to the prefix's real hosts, so traffic forwarded on the false route dies at its edge.
5. Detection. The victim's monitoring, if it pages on RPKI-invalid announcements of its own prefixes or on best-path changes from RouteViews/RIPE RIS, sees the hijack within minutes; without that, the first report is customer noise.
6. Withdrawal. The leaking AS withdraws; convergence back takes another cycle, and route servers shed the false path at different speeds.

## Actor tiers: the same prefix, three opponents

Script kiddie: runs a VPS with BIRD and announces a hijacked prefix with no AS-path craft, tripping every RPKI-invalid alarm within minutes.

Organized intrusion set: hijacks with a valid-looking path through a cooperating or compromised AS, announces only to route servers with selective export, and times the hijack to a maintenance window. The only visibility is a best-path change from a plausible path, seen by someone watching their own prefixes' collectors.

Advanced actor: does not hijack at all; they shape. A slow de-preferencing of a competitor's path, a targeted route refresh, or exploitation of a policy relationship to make traffic take a path they can observe. No invalid announcement exists anywhere in the telemetry -- the attack lives in BGP's legitimate state space, detectable only through per-AS path stability baselines over months.

## Detection engineering artifact: a routing-specific watch rule

Route hijack detection lives outside the SIEM, in the collector feeds. The rule I run, expressed in the GoBGP/ExaBGP-style policy that most NRENs implement:

```
define PREFIX_SET = [ 203.0.113.0/24, 198.51.100.0/24 ]
protocol bgp monitor {
  ipv4 {
    import filter {
      if net in PREFIX_SET && bgp_path.first != MY_ASN
         && !bgp_path.contains(PEER_ASN) then
        print "HIJACK-ALERT ", net, " path ", bgp_path, " ", current_time;
      reject;
    };
  };
}
```

False-positive budget: my own announcements have MY_ASN first and pass the filter; the real noise is siblings and customers sharing the aggregate -- three to five ASNs enumerated from the LOAs. What survives is zero-to-two alerts per year, each worth a page. Cost is maintaining PREFIX_SET against the addressing plan, a quarterly review at worst. The honest limitation: this catches origination anomalies, not path-shaping -- that surface belongs to baselines, not rules.

## What I would hunt next

ROA lifecycle: I would hunt ROAs whose max-length or validity window no longer matches the addressing plan, because the dead ROA is the hole ROV waves traffic through. OTC deployment map: which of my peers and providers actually enforce the role attribute, probed by test announcements in a lab peering, because the enforcement map is the real blast radius.

## Proof of concept

`v5-poc/bgp-routing-security-poc.py` demonstrates the technique safely: it builds a real BGP OPEN and UPDATE -- one NLRI, one AS_PATH, 42 bytes -- and prints the hexdumps, proving an entire hijack is one craftable message, which is why edge policy is the only control. Default mode is print-only; an `--feed` flag sends the messages to an exaBGP lab peer on loopback. The script also runs the origin-hijack alert filter against a sample announcement feed.

```
if prefix in MY_PREFIXES and origin != MY_ASN \
        and origin not in CUSTOMER_ASNS:
    print("HIJACK-ALERT %s origin=%d path=[%s] peer=%d"
          % (prefix, origin, path, peer))
```

Expected output: OPEN and UPDATE hexdumps, then the filter test -- six sample announcements, five passing as own-or-customer, one "HIJACK-ALERT 203.0.113.0/24 origin=64520", ending "filter test: 6 announcements -> 1 HIJACK-ALERT(s)".

## The lab

`v5-lab/bgp-routing-security-lab.yml` runs an exaBGP peer in docker bound to loopback; the POC's `--feed 127.0.0.1 5000` sends the OPEN and UPDATE to it, and its API log shows the announcement received. Nothing touches the internet.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
