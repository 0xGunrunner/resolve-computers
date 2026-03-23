// resolve_computers.c
// BOF: Enumerate all domain computers via LDAP and bulk-resolve their IPs
//
// Output format:
//   192.168.100.10   US-DC                US-DC.us.techcorp.local
//   (unresolved)     US-EXCHANGE          US-EXCHANGE.us.techcorp.local
//
// Usage inside Adaptix beacon:
//   resolve-computers us.techcorp.local

// winsock2 must come before windows.h
#include <winsock2.h>
#include <windows.h>
#include <winldap.h>
#include <ws2tcpip.h>
#include "beacon.h"

// ── LDAP (ANSI variants) ──────────────────────────────────────────────────────
DECLSPEC_IMPORT LDAP*        __cdecl WLDAP32$ldap_initA(PCHAR HostName, ULONG PortNumber);
DECLSPEC_IMPORT ULONG        __cdecl WLDAP32$ldap_set_option(LDAP *ld, int option, void *optdata);
DECLSPEC_IMPORT ULONG        __cdecl WLDAP32$ldap_bind_sA(LDAP *ld, PCHAR dn, PCHAR cred, ULONG method);
DECLSPEC_IMPORT ULONG        __cdecl WLDAP32$ldap_search_sA(LDAP *ld, PCHAR base, ULONG scope,
                                                             PCHAR filter, PCHAR *attrs,
                                                             ULONG attrsonly, LDAPMessage **res);
DECLSPEC_IMPORT LDAPMessage* __cdecl WLDAP32$ldap_first_entry(LDAP *ld, LDAPMessage *res);
DECLSPEC_IMPORT LDAPMessage* __cdecl WLDAP32$ldap_next_entry(LDAP *ld, LDAPMessage *entry);
DECLSPEC_IMPORT PCHAR*       __cdecl WLDAP32$ldap_get_valuesA(LDAP *ld, LDAPMessage *entry, PCHAR attr);
DECLSPEC_IMPORT ULONG        __cdecl WLDAP32$ldap_value_freeA(PCHAR *vals);
DECLSPEC_IMPORT ULONG        __cdecl WLDAP32$ldap_msgfree(LDAPMessage *res);
DECLSPEC_IMPORT ULONG        __cdecl WLDAP32$ldap_unbind(LDAP *ld);

// ── Winsock ───────────────────────────────────────────────────────────────────
DECLSPEC_IMPORT INT   WSAAPI WS2_32$getaddrinfo(PCSTR node, PCSTR svc,
                                                 const ADDRINFOA *hints, PADDRINFOA *res);
DECLSPEC_IMPORT VOID  WSAAPI WS2_32$freeaddrinfo(PADDRINFOA ai);
DECLSPEC_IMPORT PCSTR WSAAPI WS2_32$inet_ntop(INT af, const VOID *src, PSTR dst, size_t size);

// ── CRT ───────────────────────────────────────────────────────────────────────
DECLSPEC_IMPORT void*  __cdecl MSVCRT$memset(void *s, int c, size_t n);
DECLSPEC_IMPORT size_t __cdecl MSVCRT$strlen(const char *s);
DECLSPEC_IMPORT char*  __cdecl MSVCRT$strcpy(char *dst, const char *src);
DECLSPEC_IMPORT char*  __cdecl MSVCRT$strcat(char *dst, const char *src);
DECLSPEC_IMPORT int    __cdecl MSVCRT$sprintf(char *buf, const char *fmt, ...);

// ── Constants ─────────────────────────────────────────────────────────────────
#define LDAP_PORT_DEFAULT    389
// LDAP_SCOPE_SUBTREE, LDAP_AUTH_NEGOTIATE, LDAP_OPT_VERSION,
// LDAP_VERSION3, LDAP_SUCCESS — all defined in winldap.h

// ── Helpers ───────────────────────────────────────────────────────────────────

// "us.techcorp.local" → "DC=us,DC=techcorp,DC=local"
static void domain_to_dn(const char *domain, char *out, int outlen) {
    MSVCRT$memset(out, 0, outlen);
    const char *seg = domain;
    const char *p   = domain;
    int pos   = 0;
    int first = 1;

    for (;;) {
        if (*p == '.' || *p == '\0') {
            int seglen = (int)(p - seg);
            if (seglen > 0) {
                if (!first && pos < outlen - 1)
                    out[pos++] = ',';
                if (pos + 3 < outlen) {
                    out[pos++] = 'D';
                    out[pos++] = 'C';
                    out[pos++] = '=';
                }
                for (int i = 0; i < seglen && pos < outlen - 1; i++)
                    out[pos++] = seg[i];
                first = 0;
            }
            if (*p == '\0') break;
            seg = p + 1;
        }
        p++;
    }
}

// "us-dc.us.techcorp.local" → "US-DC" (uppercase)
static void fqdn_to_short(const char *fqdn, char *out, int outlen) {
    MSVCRT$memset(out, 0, outlen);
    int i = 0;
    while (fqdn[i] && fqdn[i] != '.' && i < outlen - 1) {
        char c = fqdn[i];
        // uppercase
        if (c >= 'a' && c <= 'z') c = c - 'a' + 'A';
        out[i] = c;
        i++;
    }
}

// ── Entry point ───────────────────────────────────────────────────────────────
void go(char *args, int alen) {
    datap parser;
    BeaconDataParse(&parser, args, alen);
    char *domain = BeaconDataExtract(&parser, NULL);

    if (!domain || MSVCRT$strlen(domain) == 0) {
        BeaconPrintf(CALLBACK_ERROR,
            "Usage: resolve-computers <domain.fqdn>\n"
            "  e.g: resolve-computers us.techcorp.local\n");
        return;
    }

    // Build LDAP base DN from domain FQDN
    char basedn[256];
    domain_to_dn(domain, basedn, sizeof(basedn));

    BeaconPrintf(CALLBACK_OUTPUT,
        "[*] Connecting to LDAP on %s\n"
        "[*] Search base: %s\n\n",
        domain, basedn);

    // Init LDAP — passing domain name lets WLDAP32 find a DC via DNS/SRV
    LDAP *ld = WLDAP32$ldap_initA(domain, LDAP_PORT_DEFAULT);
    if (!ld) {
        BeaconPrintf(CALLBACK_ERROR, "[-] ldap_initA failed\n");
        return;
    }

    // Force LDAPv3
    int ver = LDAP_VERSION3;
    WLDAP32$ldap_set_option(ld, LDAP_OPT_VERSION, &ver);

    // Bind using current process token (Negotiate = Kerberos preferred, NTLM fallback)
    ULONG ret = WLDAP32$ldap_bind_sA(ld, NULL, NULL, LDAP_AUTH_NEGOTIATE);
    if (ret != LDAP_SUCCESS) {
        BeaconPrintf(CALLBACK_ERROR, "[-] ldap_bind_sA failed: 0x%08x\n", ret);
        WLDAP32$ldap_unbind(ld);
        return;
    }

    // Retrieve dNSHostName (FQDN) and cn (short name fallback) for all computers
    PCHAR attrs[] = { "dNSHostName", "cn", NULL };
    LDAPMessage *res = NULL;

    ret = WLDAP32$ldap_search_sA(ld, basedn, LDAP_SCOPE_SUBTREE,
                                  "(objectCategory=computer)",
                                  attrs, 0, &res);
    if (ret != LDAP_SUCCESS) {
        BeaconPrintf(CALLBACK_ERROR, "[-] ldap_search_sA failed: 0x%08x\n", ret);
        WLDAP32$ldap_unbind(ld);
        return;
    }

    // Print header
    BeaconPrintf(CALLBACK_OUTPUT, "%-18s %-24s %s\n",
                 "IP", "Short Name", "FQDN");
    BeaconPrintf(CALLBACK_OUTPUT, "%-18s %-24s %s\n",
                 "------------------", "------------------------",
                 "--------------------------------");

    int resolved   = 0;
    int unresolved = 0;

    LDAPMessage *entry = WLDAP32$ldap_first_entry(ld, res);
    while (entry) {
        char fqdn[256]  = {0};
        char sname[128] = {0};

        // Prefer dNSHostName — most reliable
        PCHAR *dns_vals = WLDAP32$ldap_get_valuesA(ld, entry, "dNSHostName");
        PCHAR *cn_vals  = WLDAP32$ldap_get_valuesA(ld, entry, "cn");

        if (dns_vals && dns_vals[0] && MSVCRT$strlen(dns_vals[0]) > 0) {
            MSVCRT$strcpy(fqdn, dns_vals[0]);
            fqdn_to_short(fqdn, sname, sizeof(sname));
        } else if (cn_vals && cn_vals[0] && MSVCRT$strlen(cn_vals[0]) > 0) {
            // Fallback: build FQDN from cn + domain
            MSVCRT$strcpy(sname, cn_vals[0]);
            MSVCRT$sprintf(fqdn, "%s.%s", sname, domain);
        }

        if (dns_vals) WLDAP32$ldap_value_freeA(dns_vals);
        if (cn_vals)  WLDAP32$ldap_value_freeA(cn_vals);

        // Skip entries with no usable name (e.g. MSA objects)
        if (MSVCRT$strlen(fqdn) == 0) {
            entry = WLDAP32$ldap_next_entry(ld, entry);
            continue;
        }

        // Resolve FQDN → IPv4
        ADDRINFOA hints;
        MSVCRT$memset(&hints, 0, sizeof(hints));
        hints.ai_family   = AF_INET;       // IPv4 only; change to AF_UNSPEC for dual-stack
        hints.ai_socktype = SOCK_STREAM;

        PADDRINFOA ai = NULL;
        char ipstr[INET_ADDRSTRLEN] = {0};

        int rc = WS2_32$getaddrinfo(fqdn, NULL, &hints, &ai);
        if (rc == 0 && ai) {
            struct sockaddr_in *sin = (struct sockaddr_in *)ai->ai_addr;
            WS2_32$inet_ntop(AF_INET, &sin->sin_addr, ipstr, sizeof(ipstr));
            BeaconPrintf(CALLBACK_OUTPUT, "%-18s %-24s %s\n", ipstr, sname, fqdn);
            resolved++;
        } else {
            BeaconPrintf(CALLBACK_OUTPUT, "%-18s %-24s %s\n",
                         "(unresolved)", sname, fqdn);
            unresolved++;
        }

        if (ai) WS2_32$freeaddrinfo(ai);
        entry = WLDAP32$ldap_next_entry(ld, entry);
    }

    WLDAP32$ldap_msgfree(res);
    WLDAP32$ldap_unbind(ld);

    BeaconPrintf(CALLBACK_OUTPUT,
        "\n[+] Done — Resolved: %d  Unresolved: %d\n",
        resolved, unresolved);
}
