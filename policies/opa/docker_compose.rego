package main

import rego.v1

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

port_tokens(port) contains token if {
	is_string(port)
	without_proto := split(port, "/")[0]
	some part in split(without_proto, ":")
	token := trim_space(part)
}

port_tokens(port) contains token if {
	is_number(port)
	token := sprintf("%d", [port])
}

port_tokens(port) contains token if {
	is_object(port)
	some key in ["published", "target"]
	val := object.get(port, key, null)
	val != null
	token := trim_space(sprintf("%v", [val]))
}

env_pairs(service) contains [key, val] if {
	env := object.get(service, "environment", null)
	is_object(env)
	some k, v in env
	v != null
	key := trim_space(k)
	val := trim_space(sprintf("%v", [v]))
}

env_pairs(service) contains [key, val] if {
	env := object.get(service, "environment", null)
	is_array(env)
	some item in env
	is_string(item)
	contains(item, "=")
	parts := split(item, "=")
	key := trim_space(parts[0])
	val := trim_space(concat("=", array.slice(parts, 1, count(parts))))
}

is_sensitive_key(key) if {
	upper_key := upper(key)
	some token in ["PASSWORD", "PASSWD", "PWD", "SECRET", "TOKEN", "API_KEY", "PRIVATE_KEY"]
	contains(upper_key, token)
}

has_pinned_version(image) if {
	contains(image, "@sha256:")
}

has_pinned_version(image) if {
	segments := split(image, "/")
	last_segment := segments[count(segments) - 1]
	tag_parts := split(last_segment, ":")
	count(tag_parts) == 2
	tag := trim_space(tag_parts[1])
	tag != ""
	lower(tag) != "latest"
}

volume_encrypted(vol_cfg) if {
	is_object(vol_cfg)
	opts := object.get(vol_cfg, "driver_opts", {})
	is_object(opts)
	lower(sprintf("%v", [object.get(opts, "encrypted", "")])) == "true"
}

# ---------------------------------------------------------------------------
# CBSL-ENC-01: Enforce TLS in transit & reject cleartext HTTP (Blocking)
# ---------------------------------------------------------------------------

deny contains msg if {
	some name, service in input.services
	some port in object.get(service, "ports", [])
	some cleartext_port in ["80", "8080"]
	cleartext_port in port_tokens(port)
	msg := sprintf("CBSL-ENC-01: Service '%s' exposes cleartext HTTP port %s (%v)", [name, cleartext_port, port])
}

deny contains msg if {
	some name, service in input.services
	some pair in env_pairs(service)
	upper(pair[0]) in ["FINERACT_SERVER_SSL_ENABLED", "SERVER_SSL_ENABLED"]
	lower(pair[1]) == "false"
	msg := sprintf("CBSL-ENC-01: Service '%s' disables TLS via '%s=%s'", [name, pair[0], pair[1]])
}

# ---------------------------------------------------------------------------
# CBSL-ENC-02: Data-at-rest & DB SSL configuration (Advisory / Infra-Dependent)
# ---------------------------------------------------------------------------

warn contains msg if {
	some name, service in input.services
	some pair in env_pairs(service)
	pair[0] == "FINERACT_HIKARI_JDBC_URL"
	not contains(pair[1], "sslmode=require")
	not contains(pair[1], "sslmode=verify-ca")
	not contains(pair[1], "sslmode=verify-full")
	msg := sprintf("CBSL-ENC-02: Service '%s' JDBC URL does not enforce SSL (sslmode=require/verify-full)", [name])
}

warn contains msg if {
	some vol_name, vol_cfg in object.get(input, "volumes", {})
	not volume_encrypted(vol_cfg)
	msg := sprintf("CBSL-ENC-02: Volume '%s' has no explicit encryption driver_opts; verify host-level disk/TDE encryption", [vol_name])
}

# ---------------------------------------------------------------------------
# CBSL-SEC-01: No hard-coded secrets or default fallbacks in manifests (Blocking)
# ---------------------------------------------------------------------------

deny contains msg if {
	some name, service in input.services
	some pair in env_pairs(service)
	is_sensitive_key(pair[0])
	not regex.match("^\\$\\{[A-Za-z_][A-Za-z0-9_]*\\}$", pair[1])
	msg := sprintf("CBSL-SEC-01: Service '%s' env '%s' uses a hard-coded secret or insecure default fallback", [name, pair[0]])
}

# ---------------------------------------------------------------------------
# CBSL-INF-01: Containers must not run as root or privileged (Blocking)
# ---------------------------------------------------------------------------

deny contains msg if {
	some name, service in input.services
	object.get(service, "user", null) == null
	msg := sprintf("CBSL-INF-01: Service '%s' does not specify a non-root 'user'", [name])
}

deny contains msg if {
	some name, service in input.services
	raw_user := object.get(service, "user", null)
	raw_user != null
	user_str := trim_space(sprintf("%v", [raw_user]))
	uid := lower(trim_space(split(user_str, ":")[0]))
	uid in ["", "0", "root"]
	msg := sprintf("CBSL-INF-01: Service '%s' is configured to run as root (user: '%v')", [name, raw_user])
}

deny contains msg if {
	some name, service in input.services
	object.get(service, "privileged", false) == true
	msg := sprintf("CBSL-INF-01: Service '%s' is configured with 'privileged: true'", [name])
}

# ---------------------------------------------------------------------------
# CBSL-INF-02: Database port (5432) must not be exposed publicly (Blocking)
# ---------------------------------------------------------------------------

deny contains msg if {
	some name, service in input.services
	some port in object.get(service, "ports", [])
	"5432" in port_tokens(port)
	msg := sprintf("CBSL-INF-02: Service '%s' exposes database port 5432 (%v)", [name, port])
}

# ---------------------------------------------------------------------------
# CBSL-INF-03: Container images must use pinned tags/digests (Blocking)
# ---------------------------------------------------------------------------

deny contains msg if {
	some name, service in input.services
	image := trim_space(object.get(service, "image", ""))
	image != ""
	not has_pinned_version(image)
	msg := sprintf("CBSL-INF-03: Service '%s' uses an unpinned or ':latest' image (%s)", [name, image])
}
