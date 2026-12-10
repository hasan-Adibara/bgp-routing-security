# BGP routing security: the protocol trusts your neighbor, so your security is what you refuse

50 minutes. That is how long Cloudflare's 1.1.1.1 resolver was unreachable for large parts of the internet on 24 June 2019, after a configuration change at a small Pennsylvania ISP propagated routes announced by AS7575 (AAPT, Australia) globally. Nobody attacked anyone. Every router in the chain did exactly what BGP told it to do: trust what your neighbor says about reachability. That event is the clearest statement of BGP's security model ever produced, and the lesson I carry into every routing security assessment is that the global routing table has no built-in verification of anything -- not origin, not path, not intent. Everything since (RPKI, ROV, peer filters) is bolt-on trust, and the bolt-on is what you assess.

## Three failure families, not one

The taxonomy of failure has three families, and assessments that conflate them produce useless findings. Origin hijack: someone announces prefixes they do not own, accidentally (a typo in an IRR or a fat-fingered announcement) or deliberately (the 2008 Pakistan Telecom hijack of YouTube -- AS36561's 208.65.152.0/22 announced more-specific and propagated by PCCW's AS3491 -- is still the canonical case study). Route leak: someone accepts a route they should not and propagates it onward -- the 2019 event and the repeated national-carrier leaks that blackholed traffic for years. Path manipulation: AS_PATH shortening, prepending abuse, or the peer-lock/route-server blind spots at IXPs where route servers relay announcements without policy context. Each family has different detection, different mitigation, and different economics; a report that says "the network is exposed to BGP hijacking" has said nothing. And the families split by who actually intercepts them: origin hijacks are stopped by the victim's neighbors (ROV), leaks are stopped by the leaker's own policy (RFC 9234), and path games are stopped by almost nothing deployed today -- so the three families demand three different conversations with three different owners.

## RPKI: validation without enforcement is a dashboard

Origin validation is the most mature control and the one I assess hardest. RPKI signs the mapping between prefix and authorized origin AS in Route Origin Authorizations (ROAs), and routers perform Route Origin Validation per RFC 6811 -- but here is the part operators get wrong constantly: RFC 6811 defines validation states (valid, invalid, not-found) and explicitly does NOT define enforcement. A router can validate everything and drop nothing. Every ROV assessment I run has the same structure: is the trust anchor locator (TAL) synchronized, are the cache instances running (routinator, octorpki, rpki-client), what are the actual import policies -- do they set validity-based actions, and critically, what happens to "invalid":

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

Then the ROA lifecycle itself. A ROA with `maxLength` set loosely (or omitted where aggregates are announced) creates announcement flexibility that attackers use, and a stale ROA after a renumbering turns a routine BGP change into a self-hijack. I check ROA freshness against current announcements as a first-class finding, because I have seen operators RPKI-invalid their own traffic by announcing a deaggregated prefix outside their maxLength. It is an embarrassing way to take yourself offline, and it happens more often than the attacks do.

## Leak protection: RFC 9234 and the policy grind

Leak protection is younger and weaker. RFC 9234 (BGP Role, evolving the earlier draft mechanisms around RFC 7999's ONLY-TO-CUSTOMER well-known community) lets autonomous systems declare their relationship in the update itself, so a route learned from a peer cannot be re-announced to another peer -- the structural fix for exactly the 2019 failure. Deployment is a fraction of ROV's, because it requires bilateral coordination while ROV only requires the signer. IRR-based filtering (building peer import policies from as-sets declared in the RIR databases, per RFC 7454's BGP OPSEC guidance) remains the workhorse: in assessments I ask for the actual peer policy generation -- `aut-num` and `route-set` references, the last regeneration date, and whether the tooling is IRRdb or something current -- because stale as-sets are the single most common cause of both false-blocking and leak acceptance. MAX-PREFIX handling is the unglamorous control that actually stops incident amplification: a session that resets on prefix-count overrun stops a leak at the first hop, while a session that just logs it forwards the disaster downstream. I have watched the difference in real incidents.

## Check the outbound direction too

In assessments I also check the outbound direction, because it is the one operators forget. Route leaks are not only something that happens to you -- the 2019 leak propagated because multiple networks announced routes they had no right to announce, and any of them could have stopped it with basic policy. Outbound review means: every export policy says explicitly what leaves (customer, peer, transit), no default-announce behaviors, and martian/bogon filtering in both directions (RFC 7454 again -- never accept or announce RFC 1918, 100.64.0.0/10, or unallocated space). A network that polices imports but exports on a default accept is one misconfigured customer session away from being the next case study. The technique-versus-artifact mapping I assess against:

| Control | Protocol artifact | What it intercepts | Field deployment reality |
|---|---|---|---|
| RPKI ROV (enforced) | ROA objects, RFC 6811 states | origin hijacks | partial: valid widely, invalid often unfiltered |
| RFC 9234 Role / OTC | role in OPEN, OTC community | route leaks downstream | rare, needs bilateral will |
| IRR-based peer filters | aut-num/route-set | unknown announcements | common but stale as-sets everywhere |
| MAX-PREFIX with reset | session teardown | leak amplification | commonly set too high or log-only |
| Bogon filtering both ways | RFC 7454 lists | martians in and out | usually inbound-only |
| Peer-lock at IXPs | route-server policy | path leaks via route servers | inconsistent per exchange |

## Your edge is policy, and the rest is borrowed trust

BGP has no identity layer, so every security property you want must be installed at your edge as policy, and your real perimeter is not your ASN -- it is the set of policies every AS in every path to you applies on your behalf. The 2019 outage reached the globe through operators who had never heard of the announcing networks. That is why MANRS-style obligations (filtering, anti-spoofing, coordination, global validation) matter more than any single control: the network is only as protected as its least careful transit provider, and you do not choose your attackers' transit providers. It also reframes RPKI economics for the holdouts: ROV enforcement costs a validation cache and a policy line, while a single route leak incident costs the NOC a night and the customers an SLA credit. The asymmetry is enormous and still networks defer it. Why? Because the cost is paid this quarter and the incident is paid some other quarter, and networks are run by humans who allocate pain the same way everyone does.

## Monitoring and the findings that survive review

The detection surface in routing security is flow-shaped and historical: route-collector feeds (RIPE RIS, RouteViews) replay past incidents and verify current announcements; RPKI monitoring (routinator dashboards plus third-party validity checks) catches self-hijacks within minutes of the announcement; looking-glass cross-checks at peering points catch asymmetric policy. Concrete identifiers I build assessments on: prefix-origin mismatches on your space from RIS/RouteViews replays, ROV-invalid flags on your own announcements (self-hijack), sudden path-length collapses toward your prefixes (path manipulation), and prefix-count velocity on every eBGP session (the MAX-PREFIX tripwire working). When I write this assessment up, the findings that survive are concrete: validation states computed but not enforced on x of y sessions; IRR filters last generated before the current as-set contents; no MAX-PREFIX reset on two transit sessions; ROAs covering production space but missing the deaggregated range used for testing (which is exactly the range an attacker will announce). Vague routing security guidance is worse than none -- it lets the NOC believe the box is doing something the box is not doing.

One pattern from telco work that I now check first: the most common self-inflicted incident is not an attack at all -- it is the network's own renumbering or dr-range announcement falling outside its ROA maxLength, blackholed by downstream ROV enforcers within minutes. RPKI turns a ROA into a production control, and production controls need change management like everything else.

If you take one thing from this: BGP trusts whatever your neighbor tells it, so your routing security is not what you validate -- it is what you refuse to accept, on every session, including the ones that have been quiet for years.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
