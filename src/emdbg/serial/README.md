# Serial Connection Management

The PX4 NSH can be accessed via a context manager.
The received stream is polled in a background thread so that no data is lost.
On initial connection (including freshly enumerated USB CDC-ACM ports), `sync_prompt()`
can drain startup banners or stray probe bytes before issuing the first command, and
`last_command_delivered` tracks whether command bytes were written to the transport
prior to an unexpected disconnect.
See the `emdbg.serial.protocol.CommandPrompt` class for all functionality.

```py
with emdbg.serial.nsh(serial) as nsh:
	# Log all received data to file
	nsh.log_to_file("path/to/log.txt")

	# Send a command and wait for response
	response = nsh.command("top once")

	# Disable logging and close log file
	nsh.log_to_file(None)
```
