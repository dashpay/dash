# Seeds

Utility to generate the seeds.txt list that is compiled into the client
(see [src/chainparamsseeds.h](/src/chainparamsseeds.h) and other utilities in [contrib/seeds](/contrib/seeds)).

The seeds compiled into the release are created from the current protx list and AS map
data. Run the following commands from the `/contrib/seeds` directory:

```bash
dash-cli protx list valid true 2589000 > protx_list.json
curl https://raw.githubusercontent.com/fjahr/asmap-data/main/latest_asmap.dat > asmap-filled.dat

# Quick check that the onion seeds still accept connections (Tor's SOCKS proxy on 9050).
# It does not prove a seed works; see the handshake rule below.
while IFS= read -r line
do
  address=$(echo $line | cut -d':' -f1)
  port=$(echo $line | cut -d':' -f2)
  nc -v -x 127.0.0.1:9050 -z $address $port
done < "onion_seeds.txt"

python3 makeseeds.py -a asmap-filled.dat -p protx_list.json -o onion_seeds.txt > nodes_main.txt
python3 generate-seeds.py . > ../../src/chainparamsseeds.h
```

`makeseeds.py` takes only the first Core P2P address of each masternode from the protx list, so
`onion_seeds.txt` is kept by hand. New candidates are the onion addresses a node with Tor knows
(`getnodeaddresses 0 onion`). Keep existing and new entries only if they answer a `version` handshake
with `NODE_NETWORK` at the chain tip on the default port. Keep at most 4 onion addresses of
masternodes (by MNAUTH) whose registered IPv4 address is in the same ASN.

Make sure to use a recent block height in the "protx list" call. After updating, create a PR and
specify which block height you used so that reviewers can re-run the same commands and verify
that the list is as expected.
