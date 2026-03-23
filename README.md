# resolve-computers BOF

A Beacon Object File (BOF) for [Adaptix C2](https://github.com/Adaptix-Framework/AdaptixC2) that enumerates all domain computers via LDAP and resolves their IP addresses in a single command.

## Output

```
IP                 Short Name               FQDN
------------------ ------------------------ --------------------------------
192.168.1.2        US-DC                    US-DC.us.techcorp.local
192.168.1.3        US-EXCHANGE              US-Exchange.us.techcorp.local
192.168.1.31       US-MGMT                  US-Mgmt.us.techcorp.local
...
192.168.100.138    STUDENT138               student138.us.techcorp.local

[+] Done -- Resolved: 29  Unresolved: 0
```

## Why

Standard AD enumeration tools give you hostnames. Getting IPs requires either:
- Running `nslookup` per host (slow, spawns processes)
- Using `listdns` (only shows cached entries)
- Bulk PowerShell DNS resolution (breaks over SOCKS5 tunnels)

This BOF does it all in one shot — LDAP query for all computer objects + bulk DNS resolution — running entirely inside the beacon process. No child processes, no disk writes.

Particularly useful when enumerating via SOCKS5 tunnel and populating `/etc/hosts` for downstream tool usage (proxychains, bloodhound-python, impacket, etc).

## Usage

```
resolve-computers <domain.fqdn>
```

Example:
```
resolve-computers us.techcorp.local
```

## How It Works

1. Binds to LDAP on the target domain using the current beacon token (Kerberos → NTLM fallback via `LDAP_AUTH_NEGOTIATE`)
2. Queries `(objectCategory=computer)` — MSA objects without a `dNSHostName` are automatically skipped
3. Resolves each FQDN to IPv4 via `getaddrinfo`
4. Prints IP, short name, and FQDN in a clean table

## Building

### Prerequisites

```bash
apt install mingw-w64
```

### Standalone build

```bash
# Clone the Adaptix Extension-Kit to get beacon.h
git clone https://github.com/Adaptix-Framework/Extension-Kit
cp Extension-Kit/_include/beacon.h .

# Build
x86_64-w64-mingw32-gcc -masm=intel -w -Wno-incompatible-pointer-types -Os -DBOF -c \
    -I. resolve_computers.c -o resolve_computers.x64.o

x86_64-w64-mingw32-strip --strip-unneeded resolve_computers.x64.o
```

### As part of Extension-Kit SAL-BOF

1. Place `resolve_computers.c` in `SAL-BOF/resolvecomputers/`
2. Add to `SAL-BOF/Makefile` (see Makefile in this repo for the two lines to add)
3. Add `resolve_computers.axs` content to `SAL-BOF/sal-bof.axs`
4. Run `make` from the `SAL-BOF` directory

## Wiring into Adaptix

Add to your SAL-BOF `.axs` file:

```javascript
var cmd_resolve_computers = ax.create_command(
    "resolve-computers",
    "Enumerate all domain computers via LDAP and resolve their IPs",
    "resolve-computers us.techcorp.local"
);
cmd_resolve_computers.addArgString("domain", true);
cmd_resolve_computers.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let domain     = parsed_json["domain"];
    let bof_params = ax.bof_pack("cstr", [domain]);
    let bof_path   = ax.script_dir() + "_bin/resolve_computers." + ax.arch(id) + ".o";

    ax.execute_alias(id, cmdline,
        `execute bof "${bof_path}" ${bof_params}`,
        "BOF implementation: resolve-computers"
    );
});
```

Then add `cmd_resolve_computers` to the `create_commands_group` call at the bottom of the `.axs` file.

## Files

| File | Description |
|---|---|
| `resolve_computers.c` | BOF source |
| `resolve_computers.x64.o` | Prebuilt x64 object file |
| `resolve_computers.axs` | Adaptix command registration snippet |
| `Makefile` | Extension-Kit SAL-BOF Makefile with resolve-computers entries added |

## Tested On

- Adaptix C2 with Kharon agent
- Windows Server 2019 domain controllers
- Domain: `us.techcorp.local` (CRTE lab)
- 29/29 hosts resolved, 0 unresolved

## Notes

- x86/x32 build is included in the Makefile but untested
- IPv4 only (`AF_INET`); change `hints.ai_family` to `AF_UNSPEC` for dual-stack
- The BOF uses `LDAP_AUTH_NEGOTIATE` — it authenticates as the current beacon token, no explicit credentials needed

## Credits

Built for [Adaptix C2](https://github.com/Adaptix-Framework/AdaptixC2) using the [Extension-Kit](https://github.com/Adaptix-Framework/Extension-Kit) BOF pattern.
