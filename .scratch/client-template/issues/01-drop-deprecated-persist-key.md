# Drop deprecated persist-key from the client template

Status: needs-triage

The OpenVPN 2.7.10 Windows client logs: "DEPRECATED OPTION: --persist-key option ignored. Keys are now always persisted across restarts."

`write_client_template` in `lib/openvpn.sh` still emits `persist-key`. It does no harm, but every 2.7 client shows the warning. Before dropping it, check that it changes nothing for the 2.5/2.6 clients the tool supports, and for OpenVPN Connect.
