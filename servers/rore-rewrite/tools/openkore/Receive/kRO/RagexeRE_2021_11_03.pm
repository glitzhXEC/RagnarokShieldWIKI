#########################################################################
#  OpenKore - Packet Receiveing
#  This module contains functions for Receiveing packets to the server.
#
#  This software is open source, licensed under the GNU General Public
#  License, version 2.
#  Basically, this means that you're allowed to modify and distribute
#  this software. However, if you distribute modified versions, you MUST
#  also distribute the source code.
#  See http://www.gnu.org/licenses/gpl.html for the full license.
########################################################################
# Korea (kRO) # by alisonrag
# The majority of private servers use eAthena, this is a clone of kRO
package Network::Receive::kRO::RagexeRE_2021_11_03;
use strict;
use base qw(Network::Receive::kRO::RagexeRE_2020_07_23);
use Globals qw($net $conState_tries %timeout_ex);
use Log qw(debug error warning);

sub new {
	my ($class) = @_;
	my $self = $class->SUPER::new(@_);

	# The local viewer (roBrowser at packetver 20211103) only hooks
	# AC_ACCEPT_LOGIN3 (0x0AC4). The inherited packet list has both 0x0069
	# and 0x0AC4 pointing at account_server_info and reconstruct() picks the
	# lowest id, so the login reply was sent as 0x0069, the browser ignored
	# it and the login appeared to "disconnect" right after the password.
	$self->{packet_lut}{account_server_info} = '0AC4';

	# Same problem for the map accept-enter: 'map_loaded' has 0x0073, 0x02EB
	# and 0x0A18 in the table and reconstruct() picks the lowest, but a
	# 20211103 client only handles 0x02EB (ZC_ACCEPT_ENTER2). Without this the
	# viewer receives the map actors but never leaves the loading screen.
	$self->{packet_lut}{map_loaded} = '02EB';

	# Same lowest-id problem for the char-server map info: the table has
	# 0x0071 (old) and 0x0AC5 (2021). reconstruct() picked 0x0071, which the
	# viewer's packetver 20211103 client does not hook, so character select
	# silently failed and the map socket closed. Pin it to 0x0AC5.
	$self->{packet_lut}{received_character_ID_and_Map} = '0AC5';

	# RoPlay identify (0x0AF5, 8 bytes: id, len, "ROPL"). The RoRE map server
	# echoes it; with no handler the parser logs "Unknown switch: 0AF5" and the
	# generic unpack below can die, which disconnects the bot.
	$self->{packet_list}{'0AF5'} = ['roplay_identify', 'v a4', [qw(len magic)]];

	# ZC_CANCEL_BATTLE_FIELD (8 bytes). RoRe sends it right after map login;
	# without an entry the parser warns "Unknown switch: 07EF" on every login.
	$self->{packet_list}{'07EF'} = ['battle_field_cancel', 'V v', [qw(BFNO result)]];

	# 0x0A80 (6 bytes): RoRe custom, unknown to the official client's registry
	# too. Registering it keeps the parser from warning on every map entry.
	$self->{packet_list}{'0A80'} = ['rore_custom_0a80', 'a4', [qw(data)]];

	# 0x0B04 is 190 bytes for packetver 20211103 (the client's own table says
	# so; our earlier guess of 90 desynced the whole stream).
	$self->{packet_list}{'0B04'} = ['rore_custom_0b04', 'a188', [qw(data)]];

	# RoRe custom 0x0C5x family + 0x0BF6: each carries a u16 total length at
	# offset +2. Without an entry the tokenizer cannot split the stream and
	# logs "Packet Tokenizer: Unknown switch", then the map connection dies.
	# Verified lengths from live frames (logs/frames.log):
	#   0C50=42 0C54=20 0C57=33 0C58=28 0C59=52 0C5A=36 0C5B=var 0C5C=8 0C65=7 0BF6=10
	# The u16 at +2 always matched the real frame size, so "-1" (u16 length at
	# +2) is correct for this family and is what recvpackets_rore.txt says.
	# None of these exist in the 20211103 client table
	# (Network/Packets/packets2021_len_main in the RoPlay bundle), so they are
	# server -> proxy -> client only.
	# 0C58 was missing from this list until 2026-11-16: it arrives about once a
	# minute and every frame produced "Packet Parser: Unknown switch: 0C58".
	# 0x0C57 is the shield/server notice: [code:u16][text], and its text is
	# what reports "no heartbeat answer in time". Handle it separately so the
	# operator sees the reason instead of an opaque dump.
	for my $id (qw(0C50 0C54 0C58 0C59 0C5A 0C5B 0C5C 0C65 0C67 0BF6)) {
		$self->{packet_list}{$id} = ['rore_custom_0c5x', 'a*', [qw(data)]];
	}
	$self->{packet_list}{'0C57'} = ['rore_server_notice', 'a*', [qw(data)]];

	# ZC_SE_CASHSHOP_OPEN (14 bytes): the server's answer when the Cash Shop
	# is opened (cash points, kafra points, tab). The stock handler for the
	# older 0x0845 prints "Cash Points: ...C - Kafra Points: ...C" and keeps
	# the points in $cashShop{points}. Without it: "Unknown switch: 0B6E".
	$self->{packet_list}{'0B6E'} = ['cash_shop_open_result', 'V3', [qw(cash_points kafra_points tab)]];

	# RoRe's actor packets use the 2021 "entry 11" layout: a length field
	# first, then weapon/shield as 4-byte values. The stock kRO table reads
	# them as shorts, shifting every following field (position, name).
	# Verified against real server packets: 09FD decodes to sane cells
	# (e.g. 118,69 -> 118,69) and readable names.
	$self->{packet_list}{'09FF'} = ['actor_exists',
		'v C a4 a4 v3 V v2 V2 v7 V v2 V C2 a3 C3 v2 V2 C v Z*',
		[qw(len object_type ID charID walk_speed opt1 opt2 option type hair_style weapon shield lowhead midhead tophead hair_color clothes_color head_dir costume guildID emblemID manner opt3 stance sex coords xSize ySize act lv font HP maxHP isBoss body_style name)]];

	$self->{packet_list}{'09FD'} = ['actor_moved',
		'v C a4 a4 v3 V v2 V2 v V v6 V v2 V C2 a6 C2 v2 V2 C v Z*',
		[qw(len object_type ID charID walk_speed opt1 opt2 option type hair_style weapon shield lowhead tick midhead tophead hair_color clothes_color head_dir costume guildID emblemID manner opt3 stance sex coords xSize ySize lv font maxHP HP isBoss body_style name)]];

	return $self;
}

sub rore_custom_0a80 {
	my ($self, $args) = @_;
	debug "Received RoRe custom 0x0A80\n", 'parseMsg', 2;
}

sub battle_field_cancel {
	my ($self, $args) = @_;
	debug "Received ZC_CANCEL_BATTLE_FIELD (0x07EF)\n", 'parseMsg', 2;
}

sub roplay_identify {
	my ($self, $args) = @_;
	debug "Received RoPlay identify (0x0AF5)\n", 'parseMsg', 2;
}

# 0x0B04 is 190 bytes on the wire for packetver 20211103 (the client's own
# length table) and has no handler in the client either. Registering it keeps
# the parser from logging "Unknown switch" every time; the layout is opaque.
sub rore_custom_0b04 {
	my ($self, $args) = @_;
	debug "Received RoRe 0x0B04 (" . length($args->{data} || '') . " bytes)\n", 'parseMsg', 2;
}

sub rore_custom_0c5x {
	my ($self, $args) = @_;
	debug "Received RoRe 0x0C5x/0BF6 (" . length($args->{data} || '') . " bytes)\n", 'parseMsg', 2;
}

# RoRe/heartbeat notice (0x0C57): [opcode:u16][len:u16][code:u16][text].
# OpenKore's 'a*' unpack starts at +2, so $data still contains the length word:
#   $data[0:2] = total length, [2:4] = code, [4:] = text.
# "no heartbeat answer in time" here means the transport keepalive (0x0C54)
# was not answered; the answer itself is produced by the proxy, not by the bot.
sub rore_server_notice {
	my ($self, $args) = @_;
	my $raw = $args->{data} || '';
	my ($code, $text) = (0, '');
	if (length($raw) >= 4) {
		$code = unpack('v', substr($raw, 2, 2));
		$text = substr($raw, 4);
		$text =~ s/\x00+$//;
	}
	warning "RoRe server notice (0x0C57): code=$code text=$text\n";
}

# RoRe refuses a login with 0x083E (AC_REFUSE_LOGIN). The stock handler opens
# a modal dialog ("account blocked") or asks for the credentials again on the
# console, which freezes an unattended bot forever. It is usually just the
# server still holding the previous session, so wait and retry instead.
sub login_error {
	my ($self, $args) = @_;
	my $type = (defined $args->{type}) ? $args->{type} : -1;
	$net->serverDisconnect() if $net;
	# Retry slowly: RoRe blocks the IP when it sees a burst of logins, so
	# hammering the account server keeps the block alive.
	error "RoRe login refused (type $type); retrying in 300s\n", "connection";
	$conState_tries = 0;
	$timeout_ex{master}{time} = time;
	$timeout_ex{master}{timeout} = 300;
	$net->setState(1) if $net;
}

1;

