# Pilot runbook (phase 7)

Two to four weeks on a home network, to measure what [SENSOR.md](SENSOR.md) can't: false alarms
a day on real traffic, and what gets caught. The README's results come from `app.report` at the
end, not from memory.

## Before starting

- **Ask everyone in the house.** The log holds every name every device looks up for 30 days,
  which is a record of everyone's browsing. Say what's kept, for how long, and who can see it
  (the admin page, loopback only). Leave out any device whose owner says no, before the first
  start; see "Leaving a device out" below.
- **A Linux machine that stays on**, like a Raspberry Pi 4 or an old laptop, with Docker and
  a fixed LAN address (a DHCP reservation in the router). Windows and macOS Docker put the
  container behind a VM, so devices may all show up as one address.
- **Hashed or plain device addresses.** `examples/docker/sensor.toml` has `hash_clients = true`,
  so the admin page shows `3f2a...` instead of `192.168.1.23`. To know which device a flag is
  about, either turn it off for the pilot (it's your own network), or keep it on and look
  devices up with the key (below). Decide before day 1: switching midway splits each device in
  two and stops old verdicts matching.

## Setup

```sh
git clone https://github.com/AnoushahWasif/dns-server-python && cd dns-server-python
# narrow `allow` in examples/docker/sensor.toml to your LAN, e.g. ["192.168.1.0/24"]
cp .env.example .env     # and put this machine's LAN address in it
mkdir data && touch data/allowlist.txt && sudo chown -R 10001 data
docker compose run --rm admin --set-password --password-file /data/admin.json
docker compose up -d
docker compose ps        # both "healthy" within a minute
```

Then point the network at it:

1. In the router's DHCP settings, set the DNS server to the sensor's address and nothing
   else. A second, public DNS server would let devices go around it.
2. Renew leases (turn Wi-Fi off and on, or wait for the lease to run out).
3. Turn off DNS-over-HTTPS. Firefox: Settings → Privacy & Security → DNS over HTTPS → Off.
   Chrome and Edge: Settings → Privacy and security → Security → Use secure DNS → off.
   Android "Private DNS" → Off. iOS has no global switch; iCloud Private Relay skips local
   DNS for Safari and has to be off.

## First-day checks

- From a laptop: `dig @<sensor> example.com` answers, and `dig @<sensor> <a name on a feed>`
  comes back NXDOMAIN with the EDE reason.
- `docker compose logs sensor` shows both feeds loaded and "detection on".
- Admin page: `ssh -L 8053:127.0.0.1:8053 <sensor>`, then open http://127.0.0.1:8053/.
- **Search for a name you just looked up** on two different devices. If both rows show the
  same device address (often 172.17.0.1 or 172.18.0.1), Docker is hiding the real ones. Put
  the sensor on the host's own network: the three steps are at the top of
  `docker-compose.host.yml`. Then `docker compose up -d` again. Every finding depends on telling devices apart.
- **Reboot the machine once** and run `docker compose ps`. If the LAN address wasn't there yet
  when Docker started, the sensor may stay down until `docker compose up -d`.
- Every device you expect shows up within a day. A device that never does has a hard-coded
  DNS server. Blocking outbound port 53 at the router fixes that, if you want to.

## Every day (about 5 minutes)

- Open the admin page. Mark each new finding **Real** or **False alarm**. If you can't tell, look
  the device and domain up with Search before deciding, and leave it unmarked rather than
  guess.
- For a block that broke something, use **Allow**. Note which list it came from. Over-blocking
  counts against the feeds just as false alarms count against detection.
- Glance at `docker compose ps`. An unhealthy or restarting sensor means a gap in the data.

## Every week

```sh
docker compose exec admin python -m app.report --db /data/queries.db --days 7
```

Keep each week's output. Days with 0 lookups are gaps, and they should match times you know
the sensor was down.

## Looking a device up by its hash

```sh
docker compose exec admin python -c "
from pathlib import Path
from app.querylog import hash_client, load_key
key = load_key(Path('/data/queries.key'))
for i in range(1, 255):
    print(hash_client(key, f'192.168.1.{i}'), f'192.168.1.{i}')
" | grep <hash>
```

Change `192.168.1.` to your LAN's range.

## Leaving a device out

1. Give the device a fixed address in the router (a DHCP reservation). On a phone, first turn
   off the changing Wi-Fi address for this network ("Private Wi-Fi Address" on iOS,
   "Randomized MAC" on Android), or it may come back under another address and be logged.
2. Put the address in `examples/docker/sensor.toml`: `no_log = ["192.168.1.40"]`.
3. `docker compose up -d --force-recreate sensor`. The log line "leaving out 1 by address"
   confirms it. Anything already stored about the device is deleted at this point.
4. Look something up on the device, then search for that name on the admin page. Nothing
   should come up. If it does, the sensor sees a different address than you expect; the
   first-day check on device addresses says what to do.

The device is still protected by the block lists, but detection doesn't look at it. Marks made
on its findings stay in `verdicts.jsonl` until you delete that file. If the owner would rather
not use the sensor at all, set a DNS server by hand in the device's network settings.

## Ending it, or undoing it at any time

1. Set the router's DHCP DNS back to what it was, and renew leases.
2. Run the final report while the containers are still up:
   `docker compose exec admin python -m app.report --db /data/queries.db --days 30 > pilot.md`
3. `docker compose down`.
4. Delete `data/` once the numbers are in the README. Nothing in it is needed after that,
   and it's a month of the household's browsing.

## What goes in the README

From the final report: days run, devices (and how many were left out), lookups, share blocked, findings real / false alarm /
unreviewed, false alarms a day, flags by rule, and anything real that was caught, in a
sentence each. Also the gaps and what over-blocking was allowed. A handful of devices on one
network is a first reading, not a rate for offices, and the README should say so.
