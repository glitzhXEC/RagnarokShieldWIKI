#########################################################################
#  eoPlayGuard - Eternal Origin PlayGuard frames for OpenKore
#
#  Experimental. Handles:
#    0x5564 -> 0x5567 (GRF hash reply) + 0x5560 (login preauth)
#    0x0283 (map key exchange, embeds 0x5562)
#    0x5561 + 0x5568 on map login
#
#  Config: plugins/eoPlayGuard/config.txt
#  Docs  : plugins/eoPlayGuard/README.md
#
#  No secrets are committed: HWID is a local file; the 0x5568 hardware
#  profile is synthetic (profile_* in config.txt), never the real machine.
#########################################################################
package eoPlayGuard;

use strict;
use File::Basename qw(dirname);
use Cwd qw(abs_path);
use lib abs_path(dirname(__FILE__)) . '/lib';
use Plugins;
use Globals qw(%rpackets %config $masterServer $messageSender $accountID $charID);
use Log qw(message warning error debug);
use Digest::SHA qw(sha256_hex hmac_sha256_hex);
use Utils qw(getTickCount);

Plugins::register('eoPlayGuard', 'Eternal Origin PlayGuard frames', \&Unload);

my $hooks = Plugins::addHooks(
	['start3', \&on_start, undef],
	['parseMsg/pre', \&on_pre, undef],
	['Network::serverSend/pre', \&on_server_send, undef],
	['Network::serverConnect/master', \&on_login_connect, undef],
	['Network::serverConnect/char', \&on_char_connect, undef],
	['Network::serverConnect/charselect', \&on_char_connect, undef],
	['Network::serverConnect/mapserver', \&on_map_connect, undef],
	['serverDisconnect/success', \&on_disconnect, undef],
	['serverDisconnect/fail', \&on_disconnect, undef],
	['mainLoop_pre', \&on_main_loop, undef],
);

my %eo = (
	identity => '',
	grf_a => '',
	hwid => '',
	block1 => '',
	block1_file => 'plugins/eoPlayGuard/block1.txt',
	session_id_source => 'random',
	debug_packets => 1,
	enabled => 1,

	# fake hardware profile sent in 0x5568 (never the real machine)
	profile_ram_mb => 16384,
	profile_cpus => 12,
	profile_free_mb => 512000,
	profile_cpu => 'AMD Ryzen 5 5600X',
	profile_disk => 'SATA',
	profile_drive => 'C',

	# map session proof state
	sid => undef,
	session_key => undef,
	next_5561 => 0,

	# out-of-band channels seen in the live capture
	oob_enabled => 1,
	oob_assist_started => 0,
	oob_monitor_started => 0,
	oob_python => 'python',
	oob_script => 'plugins/eoPlayGuard/oob.py',
	oob_log => 'plugins/eoPlayGuard/oob.log',
	monitor_host => '168.222.60.37',
	monitor_port => 8080,
	assist_host => '168.222.60.40',
	assist_port => 3000,
	world_name => 'Eternal Origin Era',
	hwban_enabled => 0,
	hwban_host => '168.222.20.58',
	hwban_port => 8080,
);
my $orig_0283;

sub _u32_id {
	my $v = shift;
	return 0 unless defined $v;
	return unpack('V', $v) if length($v) == 4;
	return ($v =~ /^\d+$/) ? int($v) : 0;
}

sub Unload {
	restore_0283();
	$eo{oob_assist_started} = 0;
	$eo{oob_monitor_started} = 0;
	Plugins::delHooks($hooks);
}

sub cfg_path { return 'plugins/eoPlayGuard/config.txt'; }

sub read_file {
	my $p = shift;
	open my $fh, '<', $p or return '';
	binmode $fh;
	local $/;
	my $d = <$fh>;
	close $fh;
	return $d;
}

sub read_trim {
	my $d = read_file(shift);
	$d =~ s/\s+$//;
	return $d;
}

sub load_cfg {
	my $p = cfg_path();
	return unless -f $p;
	open my $fh, '<', $p or return;
	while (my $l = <$fh>) {
		$l =~ s/\r?\n$//;
		next if $l =~ /^\s*(#|$)/;
		if ($l =~ /^\s*([A-Za-z0-9_]+)\s*=\s*(.*?)\s*$/) {
			$eo{$1} = $2;
		}
	}
	close $fh;

	if (!$eo{hwid} && $eo{hwid_file} && -f $eo{hwid_file}) {
		$eo{hwid} = read_trim($eo{hwid_file});
	}
	# Server requires uppercase 64-hex HWID (lowercase causes silent timeout before 0x0AC4).
	$eo{hwid} = uc($eo{hwid}) if defined $eo{hwid};
	$eo{grf_a} = lc($eo{grf_a}) if defined $eo{grf_a};
	# Prefer a precomputed SHA256(PlayGuard.dll): the bundled pure-Perl
	# Digest::SHA is too slow for a multi-MB DLL at startup.
	if (!$eo{block1} && $eo{block1_file} && -f $eo{block1_file}) {
		$eo{block1} = uc(read_trim($eo{block1_file}));
	}
	if (!$eo{block1} && $eo{playguard_dll} && -f $eo{playguard_dll}) {
		$eo{block1} = uc(sha256_hex(read_file($eo{playguard_dll})));
	}
	$eo{block1} = uc($eo{block1}) if defined $eo{block1};
}

sub on_start {
	load_cfg();

	# make the tokenizer aware of the custom frames
	$rpackets{'5564'} = {length => 16};
	$rpackets{'5560'} = {length => 209};
	$rpackets{'5561'} = {length => 144};
	$rpackets{'5568'} = {length => 196};
	$rpackets{'5562'} = {length => 12};
	# 2025 map packet not in the 2021 table: u16 length at +2
	$rpackets{'0BF6'} = {length => -1};

	# 0x0283 is 6 bytes (account_id) on the login/char servers but 34 bytes
	# on the map server.  Keep the stock entry and swap it per connection;
	# replacing it globally would desync login/char.
	$orig_0283 = exists $rpackets{'0283'} ? { %{$rpackets{'0283'}} } : undef;

	# 0x0436 is sent by the server-type module (e.g. RagexeRE_2021_11_03
	# defines its own sendMapLogin), so do not wrap Network::Send.  Watch the
	# raw outgoing message instead.
	$eo{map_login_sent} = 0;
	$eo{sent_5561} = 0;

	my $hwid_ok   = (defined $eo{hwid}   && $eo{hwid}   =~ /^[0-9A-F]{64}$/);
	my $block1_ok = (defined $eo{block1} && $eo{block1} =~ /^[0-9A-F]{64}$/);
	my $grf_ok    = (defined $eo{grf_a}  && $eo{grf_a}  =~ /^[0-9a-f]{64}$/);
	my $id_ok     = (defined $eo{identity} && length($eo{identity}) == 64);

	warning "[eoPlayGuard] INVALID hwid (must be 64 uppercase hex ^[0-9A-F]{64}\$; generate with make_spoof_hwid.py or eo_hwid.py)\n"
		unless $hwid_ok;
	warning "[eoPlayGuard] INVALID block1 (must be 64 uppercase hex; generate with make_block1.py)\n"
		unless $block1_ok;
	warning "[eoPlayGuard] INVALID grf_a (must be 64 lowercase hex; generate with eo_grfhash.py)\n"
		unless $grf_ok;

	my $ok = ($id_ok && $grf_ok && $hwid_ok && $block1_ok) ? 'ready' : 'INCOMPLETE';
	message "[eoPlayGuard] $ok (identity=" . length($eo{identity}) .
		" grf_a=" . length($eo{grf_a}) .
		" hwid=" . length($eo{hwid}) .
		" block1=" . length($eo{block1}) . ")\n", 'system';
}

sub restore_0283 {
	$rpackets{'0283'} = $orig_0283 ? { %{$orig_0283} } : { length => 6 };
}

sub on_login_connect {
	restore_0283();
	$eo{oob_assist_started} = 0;
	$eo{oob_monitor_started} = 0;
}

sub start_oob {
	my $mode = shift || 'assist';
	return unless $eo{oob_enabled};
	return unless $config{username};
	if ($mode eq 'assist') {
		return if $eo{oob_assist_started};
	} else {
		return if $eo{oob_monitor_started};
	}
	my @cmd = (
		($eo{oob_python} || 'python'),
		($eo{oob_script} || 'plugins/eoPlayGuard/oob.py'),
		'--user', $config{username},
		'--aid', _u32_id($accountID),
		'--world', ($eo{world_name} || 'Eternal Origin Era'),
		'--monitor-host', ($eo{monitor_host} || '168.222.60.37'),
		'--monitor-port', ($eo{monitor_port} || 8080),
		'--assist-host', ($eo{assist_host} || '168.222.60.40'),
		'--assist-port', ($eo{assist_port} || 3000),
		'--minutes', 240,
		'--log', ($eo{oob_log} || 'plugins/eoPlayGuard/oob.log'),
		'--quiet',
		($mode eq 'assist' ? '--assist-only' : '--monitor-only'),
	);
	if ($eo{hwban_enabled} && $mode eq 'monitor') {
		push @cmd, '--hwban',
			'--hwban-host', ($eo{hwban_host} || '168.222.20.58'),
			'--hwban-port', ($eo{hwban_port} || 8080);
	}
	undef $@;
	my $proc;
	eval { $proc = Utils::launchApp(1, @cmd); };
	if ($@ || !$proc) {
		warning "[eoPlayGuard] OOB $mode launch failed" . ($@ ? ": $@" : '') . "\n";
		return;
	}
	if ($mode eq 'assist') { $eo{oob_assist_started} = 1; }
	else { $eo{oob_monitor_started} = 1; }
	message "[eoPlayGuard] OOB helper started ($mode)\n", 'system';
}

sub on_char_connect {
	restore_0283();
	# The official client sends /userconfig/load after the char server and
	# opens the monitor WS after the map connection.
	start_oob('assist');
}

sub trace_packet {
	return unless $eo{debug_packets};
	my ($dir, $op, $len) = @_;
	open my $fh, '>>', 'plugins/eoPlayGuard/packets.log' or return;
	printf $fh "%d %s %04X %d\n", time(), $dir, $op, $len;
	close $fh;
}

sub on_server_send {
	my (undef, $args) = @_;
	return unless $args && $args->{msg};
	my $msg = ${$args->{msg}};
	return unless defined $msg && length($msg) >= 2;
	my $op = unpack('v', substr($msg, 0, 2));
	trace_packet('S', $op, length($msg));
	if ($op == 0x0436) {
		$eo{map_login_sent} = 1;
		$eo{sent_5561} = 0;
		$eo{sid} = undef;
		$eo{session_key} = undef;
		$eo{next_5561} = 0;
		debug "[eoPlayGuard] map login (0x0436) sent\n", 'system';
		# If the server's 0x0283 / 0x5562 key arrived before 0x0436,
		# answer it now that the map login is on the wire.
		if (defined $eo{a2} && !$eo{sent_5561}) {
			eo_send_map_frames();
			$eo{sent_5561} = 1;
		}
	}
}

sub on_map_connect {
	# map-phase 0x0283 is the 34-byte key exchange, not account_id
	$rpackets{'0283'} = { length => 34 };
	$eo{sid} = undef;
	$eo{session_key} = undef;
	$eo{next_5561} = 0;
}

sub on_disconnect {
	# Stop the 0x5561 timer and clear per-map state; the next connection
	# starts a fresh session key/proof.
	$eo{map_login_sent} = 0;
	$eo{sent_5561} = 0;
	$eo{sid} = undef;
	$eo{session_key} = undef;
	$eo{next_5561} = 0;
	$eo{a2} = undef;
	$eo{b2} = undef;
	$eo{oob_assist_started} = 0;
	$eo{oob_monitor_started} = 0;
}

sub on_pre {
	my (undef, $args) = @_;
	return unless $eo{enabled};
	my $sw = $args->{switch};
	my $msg = $args->{msg};
	trace_packet('R', hex($sw), $args->{msg_size} || length($msg));
	if ($sw eq '5564') {
		handle_5564($msg);
	} elsif ($sw eq '0283') {
		handle_0283($msg);
	} elsif ($sw eq '5562') {
		handle_5562($msg);
	} elsif ($sw eq '02EB') {
		# map accept; the official client opens the monitor WS after this
		start_oob('monitor');
	}
}

sub handle_5564 {
	my $msg = shift;
	return unless length($msg) >= 16;
	my ($op, $len, $a, $b, $c) = unpack('v v V V V', substr($msg, 0, 16));

	my $a_hex = lc($eo{grf_a});
	$a_hex =~ s/[^0-9a-f]//g;
	return unless length($a_hex) == 64;

	# B = SHA256(HMAC-SHA256(identity, decimal(C) . A_hex))
	my $inner = hmac_sha256_hex($c . $a_hex, $eo{identity});
	my $b_hex = sha256_hex(pack('H*', $inner));

	# reply 0x5567: op, len, A(64), NUL, B(64), NUL, C
	my $reply = pack('v v', 0x5567, 0x8A)
		. $a_hex . "\0" . $b_hex . "\0" . pack('V', $c);
	$messageSender->sendToServer($reply);

	send_5560($a, $b);
}

sub send_5560 {
	my ($a, $b) = @_;
	return unless length($eo{hwid}) == 64 && length($eo{block1}) == 64;

	my $r = int(rand(0xFFFFFFFF));
	my $block2 = uc(sha256_hex(
		$eo{hwid}
		. sprintf('%08X', $r)
		. sprintf('%08X', $a)
		. sprintf('%08X', $b)
		. $eo{block1}
		. 'P0T2'
		. $eo{identity}
	));
	my $flag = 0;
	my $pkt = pack('v v', 0x5560, 0xD1)
		. $eo{hwid}
		. pack('V', $r)
		. pack('V', $a)
		. pack('V', $b)
		. $eo{block1}
		. $block2
		. pack('C', $flag);
	$messageSender->sendToServer($pkt);
}

sub handle_0283 {
	my $msg = shift;
	return unless length($msg) >= 34;
	# embedded 0x5562 at frame +0x12: op(2) len(2) A(4) B(4)
	my $a2 = unpack('V', substr($msg, 0x16, 4));
	my $b2 = unpack('V', substr($msg, 0x1A, 4));
	$eo{a2} = $a2;
	$eo{b2} = $b2;
	debug "[eoPlayGuard] map 0x5562 A=" . sprintf('%08X', $a2) .
		" B=" . sprintf('%08X', $b2) . "\n", 'system';

	# 0x5561 + 0x5568 go after the server's 0x0283, not after 0x0436.
	if ($eo{map_login_sent} && !$eo{sent_5561}) {
		eo_send_map_frames();
		$eo{sent_5561} = 1;
	}
}

# Some builds send the 12-byte 0x5562 frame standalone instead of embedding
# it in the 34-byte 0x0283 wrapper.
sub handle_5562 {
	my $msg = shift;
	return unless length($msg) >= 12;
	my ($op, $len, $a2, $b2) = unpack('v v V V', substr($msg, 0, 12));
	return unless $len == 12;
	$eo{a2} = $a2;
	$eo{b2} = $b2;
	debug "[eoPlayGuard] standalone 0x5562 A=" . sprintf('%08X', $a2) .
		" B=" . sprintf('%08X', $b2) . "\n", 'system';
	if ($eo{map_login_sent} && !$eo{sent_5561}) {
		eo_send_map_frames();
		$eo{sent_5561} = 1;
	}
}

sub cpu_token {
	my $s = shift;
	$s = '' unless defined $s;
	# The client stores ProcessorNameString with parentheses removed and
	# spaces replaced by '_' (e.g. "Vendor(R) Family(TM) Model" ->
	# "VendorR_FamilyTM_Model"), truncated to 23 chars + NUL.
	$s =~ s/[()]//g;
	$s =~ s/\s+/_/g;
	return substr($s, 0, 23);
}

sub fake_5568_mid {
	# 52-byte hardware middle: n1 (RAM MB), n2 (logical CPUs), pad, n3
	# (free disk MB), CPU[24], 8 zero, disk[4], drive letter, 3 zero.
	my $ram  = int($eo{profile_ram_mb})  & 0xFFFFFFFF;
	my $cpus = int($eo{profile_cpus})    & 0xFFFF;
	my $free = int($eo{profile_free_mb}) & 0xFFFFFFFF;
	my $cpu  = cpu_token($eo{profile_cpu});
	my $disk = substr($eo{profile_disk} || 'SATA', 0, 4);
	$disk .= "\0" x (4 - length($disk));
	my $drive = substr($eo{profile_drive} || 'C', 0, 1);
	return pack('V v v V', $ram, $cpus, 0, $free)
		. pack('a24', $cpu)
		. ("\0" x 8)
		. $disk
		. pack('C', ord($drive))
		. ("\0" x 3);
}

sub eo_send_map_frames {
	return unless defined $eo{a2};
	return unless length($eo{hwid}) == 64;

	my $sid;
	if (defined $eo{session_id} && $eo{session_id} =~ /^0x[0-9a-f]+$/i) {
		$sid = hex($eo{session_id});
	} elsif (($eo{session_id_source} || 'random') eq 'char') {
		$sid = _u32_id($charID);
	} elsif (($eo{session_id_source} || 'random') eq 'account') {
		$sid = _u32_id($accountID);
	} else {
		# The official client sends a value that matches no login/char ID,
		# so it is client-generated.  Only consistency between 0x5561 and
		# 0x5568 matters; generate one per map entry.
		$sid = int(rand(0xFFFFFFFF));
	}

	$eo{sid} = $sid;
	$eo{session_key} = uc(sha256_hex(
		$eo{hwid}
		. sprintf('%08X', $eo{a2})
		. sprintf('%08X', $eo{b2})
		. 'PLAYSYNC'
		. $eo{identity}
	));
	my $key = $eo{session_key};
	my $tick = getTickCount() & 0xFFFFFFFF;
	my $proof = uc(sha256_hex($key . sprintf('%08X', $tick) . 'SYNC'));

	my $p61 = pack('v v', 0x5561, 0x90)
		. pack('V', $eo{a2})
		. pack('V', $sid)
		. $eo{hwid}
		. pack('V', $tick)
		. $proof;
	$messageSender->sendToServer($p61);

	# 0x5568 is built entirely from the fake profile above; no captured
	# hardware bytes are used.  block2 = SHA256(session_key + tick + "SPEC").
	my $mid = fake_5568_mid();
	my $b2 = uc(sha256_hex($key . sprintf('%08X', $tick) . 'SPEC'));
	my $p68 = pack('v v', 0x5568, 0xC4)
		. pack('V', $eo{a2})
		. pack('V', $sid)
		. pack('V', $tick)
		. $eo{hwid}
		. $mid
		. $b2;
	$messageSender->sendToServer($p68);

	# PlayGuard's watchdog re-sends 0x5561 every 12-18 s; 0x5568 is
	# first-time only.  Without this the session hits sync_challenge_timeout.
	$eo{next_5561} = time + 12 + int(rand(7));
}

sub eo_send_5561 {
	return unless defined $eo{a2}
		&& defined $eo{sid}
		&& defined $eo{session_key}
		&& length($eo{hwid}) == 64;
	my $tick = getTickCount() & 0xFFFFFFFF;
	my $proof = uc(sha256_hex(
		$eo{session_key} . sprintf('%08X', $tick) . 'SYNC'));
	my $p61 = pack('v v', 0x5561, 0x90)
		. pack('V', $eo{a2})
		. pack('V', $eo{sid})
		. $eo{hwid}
		. pack('V', $tick)
		. $proof;
	$messageSender->sendToServer($p61);
}

sub on_main_loop {
	return unless $eo{enabled} && $eo{sent_5561};
	my $now = time;
	if (!$eo{next_5561} || $now >= $eo{next_5561}) {
		eo_send_5561();
		$eo{next_5561} = $now + 12 + int(rand(7));
	}
}

1;

