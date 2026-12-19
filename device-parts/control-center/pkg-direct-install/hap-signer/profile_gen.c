/* SPDX-License-Identifier: Apache-2.0 */
#include "profile_gen.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    const char *s;
    size_t len;
    size_t pos;
} jscan_t;

static void skip_ws(jscan_t *j) {
    while (j->pos < j->len) {
        char c = j->s[j->pos];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            j->pos++;
        } else {
            break;
        }
    }
}

static int read_json_string(jscan_t *j, char *out, size_t max_out) {
    skip_ws(j);
    if (j->pos >= j->len || j->s[j->pos] != '"') return -1;
    j->pos++;
    size_t o = 0;
    while (j->pos < j->len) {
        char c = j->s[j->pos++];
        if (c == '"') {
            if (out && max_out > 0) out[o < max_out ? o : max_out - 1U] = '\0';
            return 0;
        }
        if (c == '\\') {
            if (j->pos >= j->len) return -1;
            char e = j->s[j->pos++];
            switch (e) {
                case '"':  c = '"'; break;
                case '\\': c = '\\'; break;
                case '/':  c = '/'; break;
                case 'n':  c = '\n'; break;
                case 'r':  c = '\r'; break;
                case 't':  c = '\t'; break;
                default:   c = e; break;
            }
        }
        if (out && o + 1U < max_out) {
            out[o++] = c;
        }
    }
    return -1;
}

static int skip_json_value(jscan_t *j) {
    skip_ws(j);
    if (j->pos >= j->len) return -1;
    char c = j->s[j->pos];
    if (c == '"') return read_json_string(j, NULL, 0);
    if (c == '{' || c == '[') {
        char open = c;
        char close = (c == '{') ? '}' : ']';
        int depth = 0;
        while (j->pos < j->len) {
            char cur = j->s[j->pos];
            if (cur == '"') {
                if (read_json_string(j, NULL, 0) != 0) return -1;
                continue;
            }
            if (cur == open) depth++;
            else if (cur == close) {
                depth--;
                j->pos++;
                if (depth == 0) return 0;
                continue;
            }
            j->pos++;
        }
        return -1;
    }
    while (j->pos < j->len) {
        char cur = j->s[j->pos];
        if (cur == ',' || cur == '}' || cur == ']' ||
            cur == ' ' || cur == '\t' || cur == '\r' || cur == '\n') {
            return 0;
        }
        j->pos++;
    }
    return 0;
}

static void add_unique_perm(hap_module_meta_t *meta, const char *perm) {
    if (!perm || perm[0] == '\0') return;
    for (size_t i = 0; i < meta->num_perms; ++i) {
        if (strcmp(meta->perms[i], perm) == 0) return;
    }
    if (meta->num_perms < MAX_EXTRACTED_PERMS) {
        snprintf(meta->perms[meta->num_perms], sizeof(meta->perms[0]), "%s", perm);
        meta->num_perms++;
    }
}

static int parse_req_perms_array(jscan_t *j, hap_module_meta_t *meta) {
    skip_ws(j);
    if (j->pos >= j->len || j->s[j->pos] != '[') return skip_json_value(j);
    j->pos++;
    for (;;) {
        skip_ws(j);
        if (j->pos >= j->len) return -1;
        if (j->s[j->pos] == ']') { j->pos++; return 0; }
        if (j->s[j->pos] == '{') {
            j->pos++;
            for (;;) {
                skip_ws(j);
                if (j->pos >= j->len) return -1;
                if (j->s[j->pos] == '}') { j->pos++; break; }
                char key[128];
                if (read_json_string(j, key, sizeof(key)) != 0) return -1;
                skip_ws(j);
                if (j->pos >= j->len || j->s[j->pos] != ':') return -1;
                j->pos++;
                skip_ws(j);
                if (strcmp(key, "name") == 0 && j->pos < j->len && j->s[j->pos] == '"') {
                    char pval[128];
                    if (read_json_string(j, pval, sizeof(pval)) != 0) return -1;
                    add_unique_perm(meta, pval);
                } else {
                    if (skip_json_value(j) != 0) return -1;
                }
                skip_ws(j);
                if (j->pos < j->len && j->s[j->pos] == ',') j->pos++;
            }
        } else {
            if (skip_json_value(j) != 0) return -1;
        }
        skip_ws(j);
        if (j->pos < j->len && j->s[j->pos] == ',') j->pos++;
    }
}

static int scan_json_object(jscan_t *j, hap_module_meta_t *meta, const char *parent_key, int depth) {
    if (depth > 16) return -1;
    skip_ws(j);
    if (j->pos >= j->len || j->s[j->pos] != '{') return -1;
    j->pos++;
    for (;;) {
        skip_ws(j);
        if (j->pos >= j->len) return -1;
        if (j->s[j->pos] == '}') { j->pos++; return 0; }
        char key[128];
        if (read_json_string(j, key, sizeof(key)) != 0) return -1;
        skip_ws(j);
        if (j->pos >= j->len || j->s[j->pos] != ':') return -1;
        j->pos++;
        skip_ws(j);
        if (strcmp(key, "bundleName") == 0 &&
            (depth == 0 || (depth == 1 && parent_key != NULL && strcmp(parent_key, "app") == 0)) &&
            j->pos < j->len && j->s[j->pos] == '"') {
            char bn[256];
            if (read_json_string(j, bn, sizeof(bn)) != 0) return -1;
            if (meta->bundle_name[0] == '\0' && bn[0] != '\0') {
                snprintf(meta->bundle_name, sizeof(meta->bundle_name), "%s", bn);
            }
        } else if (strcmp(key, "bundleType") == 0 &&
                   (depth == 0 || (depth == 1 && parent_key != NULL && strcmp(parent_key, "app") == 0)) &&
                   j->pos < j->len && j->s[j->pos] == '"') {
            char bt[32];
            if (read_json_string(j, bt, sizeof(bt)) != 0) return -1;
            if (meta->bundle_type[0] == '\0' && bt[0] != '\0') {
                snprintf(meta->bundle_type, sizeof(meta->bundle_type), "%s", bt);
            }
        } else if (strcmp(key, "type") == 0 &&
                   depth == 1 && parent_key != NULL && strcmp(parent_key, "module") == 0 &&
                   j->pos < j->len && j->s[j->pos] == '"') {
            char mt[32];
            if (read_json_string(j, mt, sizeof(mt)) != 0) return -1;
            if (meta->module_type[0] == '\0' && mt[0] != '\0') {
                snprintf(meta->module_type, sizeof(meta->module_type), "%s", mt);
            }
        } else if (strcmp(key, "requestPermissions") == 0 &&
                   (depth == 0 || (depth == 1 && parent_key != NULL && strcmp(parent_key, "module") == 0)) &&
                   j->pos < j->len && j->s[j->pos] == '[') {
            if (parse_req_perms_array(j, meta) != 0) return -1;
        } else if (j->pos < j->len && j->s[j->pos] == '{') {
            if (scan_json_object(j, meta, key, depth + 1) != 0) return -1;
        } else {
            if (skip_json_value(j) != 0) return -1;
        }
        skip_ws(j);
        if (j->pos < j->len && j->s[j->pos] == ',') j->pos++;
    }
}

int parse_module_json_meta(const char *json, size_t len, hap_module_meta_t *meta) {
    if (!json || !meta || len == 0) return -1;
    memset(meta, 0, sizeof(*meta));
    jscan_t j = { json, len, 0 };
    if (scan_json_object(&j, meta, NULL, 0) != 0) return -1;
    return meta->bundle_name[0] != '\0' ? 0 : -1;
}

static int scan_profile_json_object(jscan_t *j, hap_profile_meta_t *out, const char *parent_key, int depth) {
    if (depth > 16) return -1;
    skip_ws(j);
    if (j->pos >= j->len || j->s[j->pos] != '{') return -1;
    j->pos++;
    for (;;) {
        skip_ws(j);
        if (j->pos >= j->len) return -1;
        if (j->s[j->pos] == '}') { j->pos++; return 0; }
        char key[128];
        if (read_json_string(j, key, sizeof(key)) != 0) return -1;
        skip_ws(j);
        if (j->pos >= j->len || j->s[j->pos] != ':') return -1;
        j->pos++;
        skip_ws(j);
        if (depth == 0 && strcmp(key, "type") == 0 && j->pos < j->len && j->s[j->pos] == '"') {
            char v[32];
            if (read_json_string(j, v, sizeof(v)) != 0) return -1;
            if (out->type[0] == '\0' && v[0] != '\0') {
                snprintf(out->type, sizeof(out->type), "%s", v);
            }
        } else if (depth == 0 && strcmp(key, "app-distribution-type") == 0 &&
                   j->pos < j->len && j->s[j->pos] == '"') {
            char v[32];
            if (read_json_string(j, v, sizeof(v)) != 0) return -1;
            if (out->dist_type[0] == '\0' && v[0] != '\0') {
                snprintf(out->dist_type, sizeof(out->dist_type), "%s", v);
            }
        } else if (depth == 1 && parent_key != NULL && strcmp(parent_key, "bundle-info") == 0 &&
                   strcmp(key, "bundle-name") == 0 && j->pos < j->len && j->s[j->pos] == '"') {
            char v[192];
            if (read_json_string(j, v, sizeof(v)) != 0) return -1;
            if (out->bundle_name[0] == '\0' && v[0] != '\0') {
                snprintf(out->bundle_name, sizeof(out->bundle_name), "%s", v);
            }
        } else if (j->pos < j->len && j->s[j->pos] == '{') {
            if (scan_profile_json_object(j, out, key, depth + 1) != 0) return -1;
        } else {
            if (skip_json_value(j) != 0) return -1;
        }
        skip_ws(j);
        if (j->pos < j->len && j->s[j->pos] == ',') j->pos++;
    }
}

int parse_provision_profile_json_meta(const char *json, size_t len, hap_profile_meta_t *out) {
    if (!json || !out || len == 0) return -1;
    memset(out, 0, sizeof(*out));
    jscan_t j = { json, len, 0 };
    if (scan_profile_json_object(&j, out, NULL, 0) != 0) return -1;
    return out->bundle_name[0] != '\0' ? 0 : -1;
}

typedef struct {
    char *buf;
    size_t len;
    size_t cap;
} sbuf_t;

static int sbuf_add(sbuf_t *b, const char *s, size_t n) {
    if (n > SIZE_MAX - b->len - 1U) return -1;
    if (b->len + n + 1U > b->cap) {
        size_t ncap = b->cap ? b->cap * 2U : 2048U;
        while (ncap < b->len + n + 1U) ncap *= 2U;
        char *nb = (char *)realloc(b->buf, ncap);
        if (!nb) return -1;
        b->buf = nb;
        b->cap = ncap;
    }
    if (n > 0) memcpy(b->buf + b->len, s, n);
    b->len += n;
    b->buf[b->len] = '\0';
    return 0;
}

static int sbuf_puts(sbuf_t *b, const char *s) {
    return sbuf_add(b, s, strlen(s));
}

static int sbuf_json_str(sbuf_t *b, const char *s) {
    if (sbuf_add(b, "\"", 1) != 0) return -1;
    for (const unsigned char *p = (const unsigned char *)s; *p; ++p) {
        unsigned char c = *p;
        if (c == '"') {
            if (sbuf_puts(b, "\\\"") != 0) return -1;
        } else if (c == '\\') {
            if (sbuf_puts(b, "\\\\") != 0) return -1;
        } else if (c == '\n') {
            if (sbuf_puts(b, "\\n") != 0) return -1;
        } else if (c == '\r') {
            /* normalize CRLF to LF like OHOS .p7b JSON */
        } else if (c == '\t') {
            if (sbuf_puts(b, "\\t") != 0) return -1;
        } else if (c < 0x20U) {
            char u[8];
            snprintf(u, sizeof(u), "\\u%04x", c);
            if (sbuf_puts(b, u) != 0) return -1;
        } else {
            if (sbuf_add(b, (const char *)p, 1) != 0) return -1;
        }
    }
    return sbuf_add(b, "\"", 1);
}

int generate_provision_profile_json_ex(const hap_module_meta_t *meta,
                                       const char *app_cert_pem_path,
                                       const x509_cert_info_t *app_cert,
                                       const char *apl,
                                       const char *dist_type,
                                       const char *profile_type,
                                       char **json_out, size_t *json_len_out) {
    if (!meta || !app_cert_pem_path || !app_cert || !apl || !dist_type) return -1;
    int is_debug = (profile_type && strcmp(profile_type, "debug") == 0) ? 1 : 0;
    const char *eff_type = is_debug ? "debug" : "release";
    const char *eff_dist = dist_type;
    if (is_debug && (strcmp(dist_type, "app_gallery") == 0 || strcmp(dist_type, "none") == 0)) {
        eff_dist = "none";
    }

    FILE *fp = fopen(app_cert_pem_path, "rb");
    if (!fp) return -1;
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return -1; }
    long pem_sz = ftell(fp);
    if (pem_sz <= 0 || pem_sz > 65536L) { fclose(fp); return -1; }
    if (fseek(fp, 0, SEEK_SET) != 0) { fclose(fp); return -1; }
    char *pem = (char *)malloc((size_t)pem_sz + 1U);
    if (!pem) { fclose(fp); return -1; }
    if (fread(pem, 1, (size_t)pem_sz, fp) != (size_t)pem_sz) {
        free(pem); fclose(fp); return -1;
    }
    fclose(fp);
    pem[pem_sz] = '\0';

    /* Extract exact CERTIFICATE PEM block so no leading comments leak into JSON */
    const char *cb = strstr(pem, "-----BEGIN CERTIFICATE-----");
    const char *ce = cb ? strstr(cb, "-----END CERTIFICATE-----") : NULL;
    char *clean_pem = NULL;
    if (cb && ce) {
        ce += strlen("-----END CERTIFICATE-----");
        if (*ce == '\r') ce++;
        if (*ce == '\n') ce++;
        size_t clen = (size_t)(ce - cb);
        clean_pem = (char *)malloc(clen + 2U);
        if (!clean_pem) { free(pem); return -1; }
        memcpy(clean_pem, cb, clen);
        if (clen > 0 && clean_pem[clen - 1] != '\n') clean_pem[clen++] = '\n';
        clean_pem[clen] = '\0';
        free(pem);
    } else {
        clean_pem = pem;
    }

    uint8_t h[32];
    sha256_oneshot(meta->bundle_name, strlen(meta->bundle_name), h);
    char uuid_str[40];
    snprintf(uuid_str, sizeof(uuid_str),
             "%02x%02x%02x%02x-%02x%02x-4%x%02x-%x%x%02x-%02x%02x%02x%02x%02x%02x",
             h[0], h[1], h[2], h[3],
             h[4], h[5],
             (unsigned)(h[6] & 0x0fU), h[7],
             (unsigned)(0x8U | (h[8] & 0x03U)), (unsigned)(h[9] & 0x0fU), h[10],
             h[11], h[12], h[13], h[14], h[15], h[0]);

    uint64_t app_id_num = 0;
    for (int i = 0; i < 8; ++i) app_id_num = (app_id_num << 8) | h[i];
    app_id_num |= 0x1000000000000000ULL;

    const char *feature = (strcmp(apl, "normal") == 0) ? "hos_normal_app" : "hos_system_app";
    int64_t nb = app_cert->not_before > 0 ? app_cert->not_before : 1763596800LL;
    int64_t na = app_cert->not_after > nb ? app_cert->not_after : 2079129600LL;

    sbuf_t sb = {0};
    char numbuf[128];
    int err = 0;
    if (sbuf_puts(&sb, "{\"version-name\":\"2.0.0\",\"version-code\":2,\"app-distribution-type\":") != 0 ||
        sbuf_json_str(&sb, eff_dist) != 0 ||
        sbuf_puts(&sb, ",\"uuid\":") != 0 ||
        sbuf_json_str(&sb, uuid_str) != 0) {
        err = -1;
    }
    snprintf(numbuf, sizeof(numbuf),
             ",\"validity\":{\"not-before\":%lld,\"not-after\":%lld}",
             (long long)nb, (long long)na);
    if (!err && sbuf_puts(&sb, numbuf) != 0) err = -1;
    if (!err && sbuf_puts(&sb, ",\"type\":") != 0) err = -1;
    if (!err && sbuf_json_str(&sb, eff_type) != 0) err = -1;
    if (!err && sbuf_puts(&sb, ",\"bundle-info\":{\"developer-id\":\"dijun-local-dev\",") != 0) err = -1;
    if (is_debug) {
        if (!err && sbuf_puts(&sb, "\"development-certificate\":") != 0) err = -1;
    } else {
        if (!err && sbuf_puts(&sb, "\"distribution-certificate\":") != 0) err = -1;
    }
    if (!err && sbuf_json_str(&sb, clean_pem) != 0) err = -1;
    if (!err && sbuf_puts(&sb, ",\"bundle-name\":") != 0) err = -1;
    if (!err && sbuf_json_str(&sb, meta->bundle_name) != 0) err = -1;
    if (!err && sbuf_puts(&sb, ",\"apl\":") != 0) err = -1;
    if (!err && sbuf_json_str(&sb, apl) != 0) err = -1;
    if (!err && sbuf_puts(&sb, ",\"app-feature\":") != 0) err = -1;
    if (!err && sbuf_json_str(&sb, feature) != 0) err = -1;
    snprintf(numbuf, sizeof(numbuf), ",\"app-identifier\":\"%llu\"}", (unsigned long long)app_id_num);
    if (!err && sbuf_puts(&sb, numbuf) != 0) err = -1;
    if (is_debug) {
        if (!err && sbuf_puts(&sb, ",\"debug-info\":{\"device-id-type\":\"udid\",\"device-ids\":[\"0000000000000000000000000000000000000000000000000000000000000000\"]}") != 0) err = -1;
    }

    if (!err && sbuf_puts(&sb, ",\"permissions\":{\"restricted-permissions\":[") != 0) err = -1;
    for (size_t i = 0; !err && i < meta->num_perms; ++i) {
        if (i > 0 && sbuf_puts(&sb, ",") != 0) { err = -1; break; }
        if (sbuf_json_str(&sb, meta->perms[i]) != 0) { err = -1; break; }
    }
    if (!err && sbuf_puts(&sb, "]},\"acls\":{\"allowed-acls\":[") != 0) err = -1;
    for (size_t i = 0; !err && i < meta->num_perms; ++i) {
        if (i > 0 && sbuf_puts(&sb, ",") != 0) { err = -1; break; }
        if (sbuf_json_str(&sb, meta->perms[i]) != 0) { err = -1; break; }
    }
    if (!err && sbuf_puts(&sb, "]},\"issuer\":\"dijun_sovereign_ca\"}") != 0) err = -1;

    free(clean_pem);
    if (err != 0) {
        free(sb.buf);
        return -1;
    }
    *json_out = sb.buf;
    *json_len_out = sb.len;
    return 0;
}

int generate_provision_profile_json(const hap_module_meta_t *meta,
                                    const char *app_cert_pem_path,
                                    const x509_cert_info_t *app_cert,
                                    const char *apl,
                                    const char *dist_type,
                                    char **json_out, size_t *json_len_out) {
    return generate_provision_profile_json_ex(meta, app_cert_pem_path, app_cert,
                                              apl, dist_type, "release",
                                              json_out, json_len_out);
}
