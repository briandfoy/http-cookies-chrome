use lib qw(t/lib);
use Test::More;
use TestUtils;

sanity_subtest();

my $new_file = test_database_path() . '.save';
END { unlink $new_file };

my $jar;
subtest 'first jar' => sub {
	$jar = new_jar();
	isa_ok $jar, class();
	can_ok $jar, 'save';
	$jar->save( $new_file );
	};

my $jar2;
subtest 'new jar' => sub {
	$jar2 = class()->new(
		chrome_safe_storage_password => test_passphrase(),
		file                         => $new_file
		);
	isa_ok $jar2, class();
	};

subtest 'values survive the round trip' => sub {
	my( $before, $after ) = map { values_in( $_ ) } $jar, $jar2;
	ok( scalar keys %$before, 'there are cookies to compare' );
	is_deeply( $after, $before, 'saved values match the originals' );
	};

sub values_in {
	my( $jar ) = @_;
	my %values;
	$jar->scan( sub { $values{ join ' ', @_[4,3,1] } = $_[2] } );
	\%values;
	}

done_testing();


