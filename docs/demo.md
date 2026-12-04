# Local demo

Run:

```sh
make demo
```

The demo uses a fixed sender address (`172.28.0.10`) on the Compose network.
The demo client uses `172.28.0.20`, so its bait login is classified as misuse.

Other modes can be run inside the sender container, where the source address
matches the configured sender:

```sh
docker compose exec sender python -m scripts.demo --mode expected
docker compose exec sender python -m scripts.demo --mode reuse
docker compose exec sender python -m scripts.demo --mode no-record
docker compose exec sender python -m scripts.demo --mode wrong-password
docker compose exec sender python -m scripts.demo --mode wrong-username
docker compose exec sender python -m scripts.demo --mode probe
```

The client never prints the bait password. It waits for the detector alert and
exits non-zero if the expected alert does not appear.

## Recording a demo

The local demo can be captured as a GIF for a portfolio or talk.

With [vhs](https://github.com/charmbracelet/vhs), create a tape file such as
`demo.tape`:

```sh
Output demo.gif
Require bash
Set Shell "bash"
Set FontSize 18
Set Width 1200
Set Height 630
Type "make demo"
Enter
Sleep 45
Ctrl+C
```

Then run `vhs demo.tape` and commit the result under `docs/assets/`.

With `asciinema` and `svg-term` or `agg`, record the same commands and export the
terminal output to an animated asset.

Keep the recording short: show the bait submission, the `bait_misuse` alert, and
the acknowledgment. Never include real credentials or real data in the recording.

