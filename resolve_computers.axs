// ── resolve-computers ─────────────────────────────────────────────────────────
// Add this to the existing SAL-BOF .axs file, then append cmd_resolve_computers
// to the array in ax.create_commands_group() at the bottom.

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

// ── In the existing create_commands_group call at the bottom of the file: ─────
// Change:
//   var group_test = ax.create_commands_group("SAL-BOF", [..., cmd_whoami]);
// To:
//   var group_test = ax.create_commands_group("SAL-BOF", [..., cmd_whoami, cmd_resolve_computers]);
