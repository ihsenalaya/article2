# E10 network denial · N2 admission correction

The N1 control collector saved two consecutive empty snapshots. Its downstream reader only inspected the first two snapshots, so it rejected the recorded configuration counts 2, 0, 0. N2 verifies the entire sequence and its map identity. Each of the four tables must be present. Any residual rule, changed identity, gap, malformed entry or incomplete final pair invalidates the check. Transient configurations are retained before the first two consecutive empty snapshots. The upper limit remains eight reads.

The read-only implementation in [cleanup.py](cleanup.py) matches the private build byte for byte. Run `python -IB test_cleanup.py` from this directory. The twelve synthetic checks include the prior sequence, a persistent entry, a changed identity and a modified commitment. The public test builds its inventory locally. The private test uses the complete acquisition manifest. These checks yield no network observations.

The [N1 control disclosure](../../experiments/HCPU/E10-network-20261218-N1/README.md) remains separate. Only a new pilot and subsequently verified network trials can qualify the endpoint. Private trace verification requires the authorized archives.
