use lib qw(t/lib);
use Test::More;
use TestUtils;

use File::Basename qw(dirname);
use File::Path qw(make_path);
use File::Temp qw(tempdir);

sanity_subtest();

subtest 'Windows' => sub {
	local $ENV{LOCALAPPDATA} = tempdir( CLEANUP => 1 );
	my $user_data = "$ENV{LOCALAPPDATA}/Google/Chrome/User Data";

	my $old = "$user_data/Default/Cookies";
	my $new = "$user_data/Default/Network/Cookies";

	is( guess_on_windows(), undef, 'no path when there is no file' );

	touch( $old );
	is( guess_on_windows(), $old, 'finds the older location' );

	touch( $new );
	is( guess_on_windows(), $new, 'prefers the Network directory' );

	is( guess_on_windows( 'Profile 1' ), undef, 'no path for a missing profile' );

	my $profile = "$user_data/Profile 1/Network/Cookies";
	touch( $profile );
	is( guess_on_windows( 'Profile 1' ), $profile, 'finds the file for a named profile' );
	};

done_testing();

# fake the system only for the call so the file modules aren't confused
sub guess_on_windows {
	local $^O = 'MSWin32';
	scalar class()->guess_path( @_ );
	}

sub touch {
	my( $file ) = @_;
	make_path( dirname( $file ) );
	open my $fh, '>', $file or die "Could not create <$file>: $!";
	close $fh;
	}
