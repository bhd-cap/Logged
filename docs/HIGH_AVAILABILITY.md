# High availability for the head-end: plan

Status: proposal for a decision, December 2026.

The head-end (`logged-server`, ClickHouse and Postgres) runs in the datacenter behind a Cloudflare Tunnel ([DEPLOYMENT.md](DEPLOYMENT.md#datacenter-behind-cloudflare-tunnel)). This plan compares two ways to keep it running when something fails:

- **A.** Let the Proxmox cluster restart it on another node.
- **B.** Run a warm standby at a second site, the way OneVision does.

It ends with a recommendation and the facts to confirm before building.

## What an outage costs

The collectors set the targets. While the head-end is down, each collector buffers to disk: 10 to 20 GB per collector, which is hours to days of logs, depending on the client. They resend everything when it comes back. Vendor connectors (SentinelOne, Huntress and the rest) resume from their last checkpoint. **A short outage loses no client logs.**

What does stop while the head-end is down:

- detection, alerts and notifications;
- the dashboard;
- Active Directory sign-in;
- OneVision's summaries, which go stale.

So the goals are, in order:

1. Never lose logs a collector has already handed over.
2. Recover from the common failures in minutes, without anyone on site.
3. Survive the loss of the whole datacenter, more slowly.
4. Keep an off-site copy that ransomware or a mistake in the datacenter can't delete.

## One rule that shapes both options

**Only one server may be active.** Each server runs these jobs:

- polling the vendor connectors;
- pulling threat-intel feeds;
- sending notifications;
- writing the daily archive;
- detection, with its counting windows and baselines kept in memory.

Two active servers on the same databases would pull every vendor's events twice, send every alert twice, and split each detection's count between them, so thresholds would fire late or not at all. OneVision follows the same rule for its worker: exactly one site runs it.

## Option A: Proxmox HA in the datacenter

Run the head-end as **one VM**: the Docker Compose stack with the server, ClickHouse, Postgres and `cloudflared`. Add it to a Proxmox HA group. If the node under it fails, Proxmox restarts the VM on another node, usually 2 to 3 minutes after the node stops responding. `cloudflared` moves with the VM, so the tunnel reconnects by itself. Collectors resend what they buffered.

Since there's only ever one VM, the one-server rule holds without any code changes.

### Storage decides how much is lost

| | Ceph (RBD) | ZFS with storage replication | Existing SAN or NFS |
|---|---|---|---|
| Logs lost when a node dies | None: every write is on 3 nodes | Up to the replication interval (1 minute at best). Collectors already deleted those batches, so the logs are gone | None |
| Moving the VM for maintenance | Live, no downtime | Slower | Live |
| Raw disk per TB of logs | 3 TB, plus about 20% free space | 2 TB | Depends on the array |
| Needs | 3+ nodes, SSD or NVMe, a dedicated 10 GbE network at least (25 GbE for NVMe) | 2+ nodes with local ZFS | The array |
| Weak point | ClickHouse writes and merges heavily: test it on Ceph at your expected events/s | The replication gap | The array itself is a single point of failure |

Proxmox HA needs at least 3 votes in the cluster: 3 nodes, or 2 nodes plus a QDevice. Every node in the HA group needs enough free memory and CPU to take the VM.

**Ceph capacity.** Ceph keeps three copies, which is costly with 12+ months of logs. Use the hot/cold storage policy ([DEPLOYMENT.md](DEPLOYMENT.md#retention-and-archive)): the last 30 days stay on Ceph, and older data moves to object storage. That could be MinIO at Site B or a cloud bucket. Ceph then holds about a month of data instead of 13 months. Searches across older data still work, but are slower, and stop working while the object store is unreachable. Ingest and detection never touch the cold tier.

**Unflushed writes.** A node that dies takes its memory with it. Postgres recovers through its write-ahead log. ClickHouse doesn't flush each insert to disk by default, so its last few seconds of inserts can be lost. To close that gap, enable `fsync_after_insert` in `deploy/clickhouse/logged.xml`. Inserts arrive in batches, so the extra writes are few; measure the cost before turning it on.

### What A covers, and what it doesn't

- **Covered:** a node's hardware failing, a node crashing, and node maintenance (move the VM first, with Ceph or a SAN).
- **Not covered:**
  - **Losing the datacenter**, or its power, internet or Cloudflare connectivity.
  - **The storage cluster itself failing.**
  - **Corruption, ransomware or a bad change.** Replication copies them faithfully.
- The off-site backups in [DEPLOYMENT.md](DEPLOYMENT.md#7-backups-and-off-site-copies) cover the uncovered cases, but slowly: restoring terabytes takes hours.

## Option B: Warm standby at a second site, like OneVision

This copies OneVision's Phase 3 setup:

- **Site A** is active; **Site B** runs the full stack but doesn't serve.
- A **Cloudflare load balancer** checks `/readyz` at each site. The standby answers 503, so traffic only goes to Site A.
- **Postgres** streams to Site B, using the same `standby-entrypoint.sh`, `promote.sh` and `demote.sh` approach as OneVision.
- **Promotion** turns Site B into the active site. The load balancer sees it become healthy, and collectors follow the hostname.

Logged needs two things OneVision didn't:

1. **A way to keep the logs at Site B current.** Postgres replication only covers the metadata.
   - **B1. ClickHouse replication.** Store logs in replicated tables, with ClickHouse Keeper coordinating the two sites. Keeper needs a majority of 3. With 2 at Site A and 1 at Site B, losing Site A stops writes at Site B until someone steps in. So put the third Keeper vote at a third location; a small cloud VM is enough. The link between sites carries the full log stream, compressed.
   - **B2. Collectors send to both sites.** Each collector uploads every batch twice, with a buffer per site. The database doesn't need replicating, but every client's upload bandwidth doubles.
   - **B3. Restore on failover.** This is disaster recovery from backups, not HA. Up to a backup interval is lost, and restoring terabytes takes hours. It's what you get today with backups alone.
2. **A standby mode in the server.** In this mode the server stores nothing, runs no connectors, feeds, notifications, archive or detection, and answers 503 on `/readyz`. Promotion switches it to full mode. This is the server-side version of OneVision's STANDBY flag.

### What B costs

- Two full copies of the hardware and storage.
- Code changes:
  - standby mode: small;
  - replicated tables, including moving existing data: medium;
  - collector dual-send: medium.
- A third site for the Keeper vote, with B1.
- A promotion runbook. Without one, both sites could end up active, which breaks the one-server rule.
- **What you get for it:** the head-end survives the loss of the datacenter in minutes, not hours.

## Recommendation

**Build A now. Plan B for when a contract needs it.**

1. **Proxmox HA VM on Ceph**, if the cluster has 3+ nodes with SSD or NVMe and a dedicated 10 GbE or faster network. Turn on the 30-day hot tier with object storage behind it, to keep Ceph's three copies small.
   - Without Ceph, use ZFS replication every minute, and accept up to a minute of lost logs when a node dies.
   - Test ClickHouse write speed at the expected events/s before going live, either way.
2. **Off-site, immutable backups from day one:**
   - the daily archive to an object-locked bucket;
   - a scheduled ClickHouse `BACKUP`;
   - Postgres dumps or WAL archiving;
   - Proxmox Backup Server with a sync job, if you use it.

   This is the answer to losing the datacenter and to ransomware, with an RTO of hours.
3. **Move to B (with B1)** when clients need the head-end to survive a datacenter outage in minutes.
   - Site B's Proxmox cluster can host the standby VM, so A and B combine: Proxmox handles node failures, the standby handles losing the site.
   - The standby mode can be built and tested ahead of time.

Why this order:

- Node failures and maintenance are the common cases. A handles them without code changes or a promotion runbook.
- The collectors' buffering means a few minutes of downtime costs nothing.
- B doubles hardware and adds moving parts to protect against a rarer event. Until a contract needs that, backups cover it more cheaply.

## Facts to confirm before building

| Question | Why it matters |
|---|---|
| How many Proxmox nodes, and with what CPU, RAM and disks? | HA quorum, and whether every node can take the VM |
| Does the cluster run Ceph today? On what disks and what network? | Ceph vs ZFS, and how much log loss a node failure risks |
| Expected events/s at go-live and in 12 months | VM and storage size ([DEPLOYMENT.md](DEPLOYMENT.md#sizing)) |
| The longest outage and the most log loss acceptable, per failure type, including any client contract terms | Whether B is needed, and when |
| Is Site B available, with room for a second copy? | Option B, and where the cold tier and backups can live |
| Where should off-site backups go: a cloud bucket with object lock, or Site B? | Off-site and immutable copies |

## Option A setup outline

1. Create the VM, sized from [DEPLOYMENT.md](DEPLOYMENT.md#sizing), with its disks on Ceph (or local ZFS with replication to two other nodes).
2. Install Docker and start the stack with the Cloudflare override ([DEPLOYMENT.md](DEPLOYMENT.md#datacenter-behind-cloudflare-tunnel)).
3. Add it to HA: `ha-manager add vm:<id> --state started --group logged`. The HA group lists the nodes allowed to run it, in order of preference.
4. Turn on the hot/cold storage policy before the first start (it can't be added later without moving data), the archive, and backups.
5. Test it:
   - Power off the node running the VM. Time how long until `/readyz` answers through Cloudflare.
   - Check that every collector's spool drained, with `dropped` staying at 0 in Zabbix.
   - Check that the connectors caught up.
   - Repeat with a live migration, to confirm maintenance moves cause no downtime.
