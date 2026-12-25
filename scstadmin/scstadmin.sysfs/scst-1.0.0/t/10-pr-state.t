#!perl
use strict;
use warnings;
use File::Temp qw(tempdir);
use FindBin qw($Bin);
use Test::More;
use Errno qw(EBUSY EIO);
use POSIX qw(sysconf _SC_PAGESIZE);
use SCST::SCST;

require "$Bin/../../scstadmin";

# Exercise discovery and the configuration callbacks without a live target.
my $dir = tempdir(CLEANUP => 1);
mkdir "$dir/disk" or die $!;
for my $name (qw(pr_state threads_num)) {
	open my $fh, '>', "$dir/disk/$name" or die $!;
	print $fh $name eq 'pr_state' ? "version 1\ngeneration 9\n" : "2\n";
	close $fh or die $!;
}

my $dev = bless {}, 'SCST::SCST';
my $inode = (stat "$dir/disk/pr_state")[1];
my $read = \&SCST::SCST::_sysread;
my $reads = 0;
{
	no warnings 'redefine';
	local *SCST::SCST::SCST_DEVICES_DIR = sub { $dir };
	local *SCST::SCST::deviceHandler = sub { 'vdisk_nullio' };
	local *SCST::SCST::deviceCreateAttributes = sub { ({}, undef) };
	local *SCST::SCST::_sysread = sub {
		if ((stat $_[0])[1] == $inode) {
			$reads++;
			return undef; # Simulate a failed snapshot read.
		}
		return $read->(@_);
	};

	my ($attrs, $error) = $dev->deviceAttributes('disk');
	is($error, undef, 'discover device attributes');
	is($reads, 0, 'skip the snapshot before reading scalar attributes');
	is(serializeNkAttr('', $attrs), "threads_num 2\n", 'omit pr_state from non-key output');

	my @writes;
	my $saved = { pr_state => 'version 1', threads_num => 3 };
	setAttributes(undef, undef, undef, 'disk', $saved, $attrs, "# ignoring %s\n",
		      sub { push @writes, [$_[4], $_[5]]; return 0 }, 0);
	is_deeply(\@writes, [['threads_num', '3']], 'never restore a saved version line');

	local *SCST::SCST::deviceOpen = sub { 1 };
	my $snapshot = "version 1\ngeneration 9\nreservation 01 00\n" .
		       "registrant 0 0000000000000001 1 24 " . ('00' x 24) . "\n";
	local @ARGV = ('-set_dev_attr', 'disk', '-attributes', "pr_state=$snapshot");
	my $args = getArgs();
	my $state = $args->{attributes}->{pr_state};
	is($state, $snapshot, 'preserve newlines in an explicit restore');
	is($dev->restorePrState('disk', "version 1\ngeneration 0"), 0,
	   'allow an empty snapshot without a trailing newline');
	is($dev->restorePrState('disk', $state), 0, 'write an explicit snapshot');
	open my $fh, '<', "$dir/disk/pr_state" or die $!;
	is(do { local $/; <$fh> }, $snapshot, 'restore the complete holder record');
	close $fh;
	my $write = \&SCST::SCST::_syswrite;
	local *SCST::SCST::_syswrite = sub { return length($_[1]) - 1 };
	ok($dev->restorePrState('disk', $state), 'reject a short write');
	my $errors;
	local *STDERR;
	open STDERR, '>', \$errors or die $!;
	local *SCST::SCST::_syswrite = sub { return -EIO };
	ok($dev->restorePrState('disk', $state), 'propagate a failed write');
	local *SCST::SCST::_syswrite = sub { die 'unexpected write' };
	ok($dev->restorePrState('disk', 'version 1'), 'reject a saved version line');
	ok($dev->restorePrState('disk', "version 1\ngeneration 4294967296\n"),
	   'reject a generation that would wrap');
	ok($dev->restorePrState('disk', "$state\0"), 'reject embedded NULs');
	ok($dev->restorePrState('disk', $state . 'x' x (sysconf(_SC_PAGESIZE) - length($state))),
	   'reject oversized input');

	# Run the command dispatcher against the private device directory.
	local *SCST::SCST::new = sub { $dev };
	local *main::readWorkingConfig = sub { 0 };
	my $run = sub {
		local @ARGV = ('-noprompt', '-set_dev_attr', 'disk', '-attributes', @_);
		local *STDOUT;
		open STDOUT, '>', \my $output or die $!;
		return runCommand(getArgs());
	};
	open $fh, '>', "$dir/disk/pr_file_name" or die $!;
	print $fh "/old\n";
	close $fh or die $!;
	my $conflict = "pr_file_name=/new,pr_state=$state";
	my $bad_attrs = SCST::SCST::SCST_C_DEV_BAD_ATTRIBUTES();
	is($run->($conflict), $bad_attrs, 'reject a simultaneous PR file change');
	open $fh, '<', "$dir/disk/pr_state" or die $!;
	is(do { local $/; <$fh> }, $snapshot, 'leave the existing holder untouched');
	close $fh;

	my $failed_restore = sub {
		local *SCST::SCST::_syswrite = sub {
			return -EBUSY if (stat $_[0])[1] == $inode;
			return $write->(@_);
		};
		return $run->("pr_state=$state,threads_num=3", @_);
	};
	my $failure = SCST::SCST::SCST_C_DEV_SETATTR_FAIL();
	is($failed_restore->(), $failure, 'stop on a failed restore by default');
	open $fh, '<', "$dir/disk/threads_num" or die $!;
	is(scalar <$fh>, "2\n", 'skip the independent change by default');
	close $fh;
	# getArgs() keeps -cont_on_err set for subsequent calls.
	is($run->($conflict, '-cont_on_err'), $bad_attrs, 'never write either conflicting attribute');
	is($failed_restore->('-cont_on_err'), $failure, 'preserve the restore error when continuing');
	open $fh, '<', "$dir/disk/threads_num" or die $!;
	is(scalar <$fh>, "3\n", 'continue with the independent change');
	close $fh;
}

done_testing();
