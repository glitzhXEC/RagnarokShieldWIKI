#########################################################################
#  OpenKore - Packet sending
#  This module contains functions for sending packets to the server.
#
#  This software is open source, licensed under the GNU General Public
#  License, version 2.
#  Basically, this means that you're allowed to modify and distribute
#  this software. However, if you distribute modified versions, you MUST
#  also distribute the source code.
#  See http://www.gnu.org/licenses/gpl.html for the full license.
########################################################################
#  by alisonrag
package Network::Send::kRO::RagexeRE_2021_11_03;

use strict;
use base qw(Network::Send::kRO::RagexeRE_2020_07_23);
use Log qw(debug);
use Utils qw(getTickCount);

sub new {
	my ($class) = @_;
	my $self = $class->SUPER::new(@_);

	my %packets = (
		'0436' => ['map_login', 'a4 a4 a4 V2 C', [qw(accountID charID sessionID unknown tick sex)]],#23
		# RoPlay prelude the viewer replays before 0x0436. An inherited
		# definition of 0x0825 (master_login, ~140 bytes) made the parser
		# unpack past the real 8-byte packet and kill the bot, so both are
		# pinned to their real 8-byte layouts here.
		'0AF5' => ['roplay_identify', 'v V', [qw(len magic)]],#8
		'0825' => ['gepard_bypass', 'v V', [qw(len hash)]],#8
		# CZ_SE_CASHSHOP_OPEN2: the viewer's Cash Shop button (u32 tab). Only
		# here so the gateway's parser knows its length; it is passed on to
		# the server as before. Without it: "Unknown switch: 0B6D".
		'0B6D' => ['cash_shop_open_tab', 'V', [qw(tab)]],#6
		# CZ_STOP_ATTACK, 2 bytes. roBrowser sends it when the player cancels an
		# attack; the 20211103 client table lists it as 2 bytes. It is not in
		# the 2021 send table OpenKore inherited, so every viewer cancel logged
		# "Packet Parser: Unknown switch: 0118".
		'0118' => ['stop_attack', '', []],#2
	);

	$self->{packet_list}{$_} = $packets{$_} for keys %packets;

	return $self;
}

# 0x0436,23
sub sendMapLogin {
	my ($self, $accountID, $charID, $sessionID, $sex) = @_;
	my $msg;
	$sex = 0 if ($sex > 1 || $sex < 0); # Sex can only be 0 (female) or 1 (male)

	$msg = $self->reconstruct({
		switch => 'map_login',
		accountID => $accountID,
		charID => $charID,
		sessionID => $sessionID,
		unknown => 0,# 00 00 00 00
		tick => getTickCount,
		sex => $sex,
	});

	$self->sendToServer($msg);
	debug "Sent sendMapLogin\n", "sendPacket", 2;
}

1;
