# The Matter server WebSocket

Home Assistant's Matter integration does not speak Matter itself: it talks to a Matter server over
a WebSocket (`matter-python-client`). mtsm serves that protocol at `ws://<host>:5580/ws`, at
schema version 11 (the client asks for 11), so the integration works with mtsm as it does with
the Matter server add-on.

## Connecting Home Assistant

In Home Assistant: Settings › Devices & services › Add integration › Matter, answer "no" to using
the add-on (or run Home Assistant without the Supervisor), and give `ws://<mtsm's host>:5580/ws`.
Home Assistant then shows every device of mtsm's primary network with its entities. Devices
commissioned from Home Assistant (with a code) land in that network too.

One connection serves one network, because the protocol knows one fabric: `/ws` is the primary
network, `/ws/<network id>` any other (the id is the 16 hexadecimal digits mtsm shows), so a
second Home Assistant, or a second integration entry, can serve another network.

`[api] matter_server = false` turns the WebSocket off. It has no sign-in, as the Matter server
add-on has none: every program on the network can use it, so keep it on a network you trust. A web
page cannot: a request that names a page (`Origin`) is refused with 403, unless the page comes from
this very address, given as an IP address, a name without a dot or a `.local` name. At most 16
clients are connected at once; the next one gets 503. A client that falls 512 messages behind is
disconnected and starts again from the full list when it reconnects.

## What is served

- **Commands:** `start_listening`, `server_info`, `get_nodes`, `get_node`, `diagnostics`,
  `commission_with_code`, `commission_on_network`, `set_wifi_credentials`, `set_thread_dataset`,
  `open_commissioning_window`, `discover`, `interview_node`, `device_command`, `read_attribute`,
  `write_attribute`, `remove_node`, `get_vendor_names`, `ping_node`, `get_node_ip_addresses`,
  `import_test_node`, `check_node_update`, `update_node`, `set_default_fabric_label`,
  `set_acl_entry`, `set_node_binding`.
- **Events:** `node_added`, `node_updated`, `node_removed`, `attribute_updated`, `node_event`,
  `endpoint_added`, `endpoint_removed`, `server_info_updated`, `server_shutdown`.
- **Forms:** attribute values keyed `"endpoint/cluster/attribute"`, structures keyed by their
  field tags as text, octet strings as base64, numbers as numbers; command payloads, command
  responses and event data keyed by field name (`transitionTime`, `PINCode`), matched without
  regard to case.
- **Errors:** the Matter server's codes (1 commissioning failed, 3 not reachable, 5 no such node,
  8 invalid arguments, 9 unknown command, …), with the device's status where it answered.

Firmware updates are not offered yet: `check_node_update` answers that there is none.

## Tested

`tools/ha_matter_e2e.py` starts Home Assistant 2026.10.2, onboards it, adds the Matter integration
at mtsm's `/ws`, and checks that the test device's light, temperature sensor, cover and plug
appear, that Home Assistant's services reach the device, and that the device's reports reach Home
Assistant.
