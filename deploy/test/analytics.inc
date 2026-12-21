# Test double for shared handlers. A request reaching an old handler fails the test.
handle /_fjord/* {
	respond "old analytics" 410
}
handle /privacy/* {
	respond "old notice" 410
}
log test_routes {
	output stdout
	format filter {
		wrap json
		fields {
			request>headers delete
			request>remote_ip delete
			request>remote_port delete
			request>client_ip delete
			request>tls delete
			resp_headers delete
		}
	}
}
