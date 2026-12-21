log_append site {host}
log_append route {path}
log_append section {query.page}
log_append agent {header.User-Agent}
log_append origin {header.Referer}
log_append network {remote_host}
log_append peer {remote_host}
log_append verb {method}
log_append dest {header.Sec-Fetch-Dest}
log_append mode {header.Sec-Fetch-Mode}
log_append purpose {header.Sec-Purpose}
log_append legacy_purpose {header.Purpose}
log_append accept {header.Accept}
log {
	output net unix//etc/caddy/sites/.traffic/ingest.sock {
		soft_start
		dial_timeout 50ms
	}
	format filter {
		wrap json
		fields {
			request delete
			resp_headers delete
			user_id delete
			network ip_mask {
				ipv4 24
				ipv6 48
			}
			origin regexp "^(https?://[^/?#]+).*" "$1"
		}
	}
}

# Keep opt-in telemetry out of the normal access feed and the live IP list.
@fjord path /_fjord/consent.js /_fjord/measure.js /_fjord/events
log_skip @fjord
@fjord_files path /_fjord/consent.js /_fjord/measure.js
route @fjord_files {
  header Cache-Control "public, max-age=300"
  header X-Content-Type-Options nosniff
  file_server {
    root /etc/caddy/sites
    precompressed gzip
  }
}
@fjord_optin {
  method POST
  header_regexp fjordchoice Cookie "(^|;[ ]*)__Host-fjord1=on(;|$)"
}
route /_fjord/events {
  request_body {
    max_size 1536
  }
  reverse_proxy @fjord_optin unix//etc/caddy/sites/.traffic/events.sock {
    header_up -Cookie
    header_up -Authorization
    header_up -Referer
    header_up -User-Agent
    transport http {
      response_header_timeout 3s
    }
  }
  respond 403
}
