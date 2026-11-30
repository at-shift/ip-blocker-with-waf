<?php
/** Optional real-SQL fixture: wp eval-file tests/login-wordpress.php on this disposable DB only. */
if ( ! defined( 'WP_CLI' ) || ! WP_CLI || 'ipbw_login_20261130' !== DB_NAME ) { throw new RuntimeException( 'Use the isolated login fixture database.' ); }
wp_set_current_user( 1 );
$GLOBALS['checks'] = 0;
function login_sql_check( $ok, $label ) { ++$GLOBALS['checks']; if ( ! $ok ) { throw new RuntimeException( $label ); } }
global $wpdb;
$tables = array( 'cloudsecurewp_login_log', 'wfLogins', 'wfHits' );
foreach ( $tables as $table ) { login_sql_check( false !== $wpdb->query( 'DROP TABLE IF EXISTS `' . $wpdb->prefix . $table . '`' ), 'remove disposable provider table' ); }
$wpdb->query( "CREATE TABLE {$wpdb->prefix}cloudsecurewp_login_log (id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY, name VARCHAR(60), ip VARCHAR(39), status INT, method INT, login_at DATETIME)" );
$wpdb->query( "CREATE TABLE {$wpdb->prefix}wfLogins (id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY, hitID INT, ctime DOUBLE(17,6) UNSIGNED, fail TINYINT UNSIGNED, action VARCHAR(40), username VARCHAR(255), userID INT UNSIGNED, IP BINARY(16), UA TEXT)" );
$wpdb->query( "CREATE TABLE {$wpdb->prefix}wfHits (id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY, IP BINARY(16), ctime DOUBLE(17,6) UNSIGNED, action VARCHAR(64), actionData TEXT)" );
$at = time() - 120;
foreach ( array( 1, 2, 3, 4 ) as $status ) {
	for ( $i = 0; $i < 35; ++$i ) { $wpdb->insert( $wpdb->prefix . 'cloudsecurewp_login_log', array( 'name' => 'DO_NOT_READ_ACCOUNT', 'ip' => '9.9.9.9', 'status' => $status, 'login_at' => wp_date( 'Y-m-d H:i:s', $at + $i ) ) ); }
}
foreach ( array( 'loginOK' => 0, 'logout' => 0, 'loginFailValidUsername' => 1, 'loginFailInvalidUsername' => 1, 'loginFailPasskey' => 1, 'loginFailPasskeyRequired' => 1, 'unknown' => 1 ) as $action => $fail ) {
	for ( $i = 0; $i < 35; ++$i ) { $wpdb->query( $wpdb->prepare( "INSERT INTO {$wpdb->prefix}wfLogins (IP, ctime, fail, action, username, userID, UA) VALUES (UNHEX(%s), %f, %d, %s, %s, 123, %s)", bin2hex( inet_pton( '::ffff:9.9.9.9' ) ), $at + $i + 0.25, $fail, $action, 'DO_NOT_READ_ACCOUNT', 'DO_NOT_READ_AGENT' ) ); }
}
// The action alone is insufficient: fail=0 rows with a failure action are excluded too.
$wpdb->query( $wpdb->prepare( "INSERT INTO {$wpdb->prefix}wfLogins (IP, ctime, fail, action) VALUES (UNHEX(%s), %f, 0, %s)", bin2hex( inet_pton( '::ffff:9.9.9.9' ) ), $at, 'loginFailValidUsername' ) );
foreach ( array( 'lockedOut', 'blocked:waf', 'blocked:wordfence', 'authFail:rest' ) as $action ) {
	for ( $i = 0; $i < 35; ++$i ) { $wpdb->query( $wpdb->prepare( "INSERT INTO {$wpdb->prefix}wfHits (IP, ctime, action, actionData) VALUES (UNHEX(%s), %f, %s, %s)", bin2hex( inet_pton( '::ffff:9.9.9.9' ) ), $at + $i + 0.5, $action, '{"category":"sqli","private":"DO_NOT_READ_PAYLOAD"}' ) ); }
}
// Out-of-period records and future records must not inflate either table's counts.
foreach ( array( time() - 25 * HOUR_IN_SECONDS, time() + HOUR_IN_SECONDS ) as $other ) {
	$wpdb->insert( $wpdb->prefix . 'cloudsecurewp_login_log', array( 'ip' => '9.9.9.9', 'status' => 2, 'login_at' => wp_date( 'Y-m-d H:i:s', $other ) ) );
	$wpdb->query( $wpdb->prepare( "INSERT INTO {$wpdb->prefix}wfLogins (IP, ctime, fail, action) VALUES (UNHEX(%s), %d, 1, %s)", bin2hex( inet_pton( '::ffff:9.9.9.9' ) ), $other, 'loginFailValidUsername' ) );
	$wpdb->query( $wpdb->prepare( "INSERT INTO {$wpdb->prefix}wfHits (IP, ctime, action) VALUES (UNHEX(%s), %d, %s)", bin2hex( inet_pton( '::ffff:9.9.9.9' ) ), $other, 'lockedOut' ) );
}
$counts = array();
foreach ( $tables as $table ) { $counts[$table] = $wpdb->get_var( 'SELECT COUNT(*) FROM `' . $wpdb->prefix . $table . '`' ); }
foreach ( array( 'cloudsecure_login' => 2, 'wordfence_login' => 4, 'wordfence_lockout' => 1 ) as $source => $expected ) {
	$rows = IP_Blocker_WAF_Sources::read( $source );
	login_sql_check( is_array( $rows ) && $expected === count( $rows ), $source . ' exact supported groups from actual MySQL' );
	foreach ( $rows as $row ) {
		login_sql_check( 35 === $row['count'] && 35 === $row['burst_count'] && $row['candidate'], $source . ' excludes success/unknown/future/old rows' );
		login_sql_check( '9.9.9.9' === $row['ip'] && wp_date( 'Y-m-d H:i:s', $at + 34 ) === $row['last_seen'], $source . ' canonical IP and site timezone' );
	}
	login_sql_check( false === strpos( wp_json_encode( $rows ), 'DO_NOT_READ' ), $source . ' no private provider fields returned' );
}
foreach ( $counts as $table => $before ) { login_sql_check( $before === $wpdb->get_var( 'SELECT COUNT(*) FROM `' . $wpdb->prefix . $table . '`' ), 'provider records unchanged ' . $table ); }
// The latest-row bound applies before filtering for failures.
$digits = '(SELECT 0 AS n UNION ALL SELECT 1 UNION ALL SELECT 2 UNION ALL SELECT 3 UNION ALL SELECT 4 UNION ALL SELECT 5 UNION ALL SELECT 6 UNION ALL SELECT 7 UNION ALL SELECT 8 UNION ALL SELECT 9)';
login_sql_check( 10000 === $wpdb->query( $wpdb->prepare( "INSERT INTO {$wpdb->prefix}wfLogins (IP, ctime, fail, action) SELECT UNHEX(%s), %d, 0, 'loginOK' FROM {$digits} a CROSS JOIN {$digits} b CROSS JOIN {$digits} c CROSS JOIN {$digits} d", bin2hex( inet_pton( '::ffff:1.1.1.1' ) ), $at ) ), 'insert bounded retention fixture' );
login_sql_check( array() === IP_Blocker_WAF_Sources::read( 'wordfence_login' ), 'latest 10000-row bound before filtering' );
$wpdb->query( "DELETE FROM {$wpdb->prefix}wfLogins WHERE action = 'loginOK'" );
$ids = array( 'Login history', 'Lockout requests', 'Login failed', 'Login disabled', 'Invalid username', 'Passkey login failed', 'Passkey required', 'Security observations', 'Local security records', 'Read existing security logs', 'The selected provider is not active.' );
foreach ( glob( WP_PLUGIN_DIR . '/atshift-ip-blocker/languages/atshift-ip-blocker-*.mo' ) as $file ) {
	$mo = new MO(); login_sql_check( $mo->import_from_file( $file ), 'WordPress reads compiled catalog ' . basename( $file ) );
	foreach ( $ids as $id ) { login_sql_check( $id !== $mo->translate( $id ), 'new translated label ' . basename( $file ) . ': ' . $id ); }
}
update_option( 'ipbw_settings', array( 'sources' => array( 'cloudsecure_login', 'wordfence_login', 'wordfence_lockout' ), 'editing' => '0', 'threshold' => 30, 'minutes' => 10 ), false );
echo 'PASS ' . $GLOBALS['checks'] . ' real MySQL provider, retention, timezone and WordPress catalog checks' . PHP_EOL;
