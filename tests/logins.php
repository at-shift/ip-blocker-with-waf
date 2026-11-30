<?php
/** Synthetic login records only. No real provider data or WordPress configuration. */
define( 'ABSPATH', __DIR__ );
define( 'ARRAY_A', 'ARRAY_A' );
define( 'HOUR_IN_SECONDS', 3600 );
$capable = true; $multisite = false; $options = array(); $transients = array(); $checks = 0;
class WP_Error {
	public $code; public $message;
	public function __construct( $code, $message ) { $this->code = $code; $this->message = $message; }
	public function get_error_code() { return $this->code; }
	public function get_error_message() { return $this->message; }
}
class Login_Redirect extends RuntimeException {}
function is_wp_error( $v ) { return $v instanceof WP_Error; }
function __( $v, $domain = '' ) { return $v; }
function esc_html( $v ) { return htmlspecialchars( (string) $v, ENT_QUOTES, 'UTF-8' ); }
function esc_attr( $v ) { return esc_html( $v ); }
function esc_url( $v ) { return esc_html( $v ); }
function esc_html__( $v, $domain = '' ) { return esc_html( $v ); }
function esc_html_e( $v, $domain = '' ) { echo esc_html( $v ); }
function esc_attr_e( $v, $domain = '' ) { echo esc_html( $v ); }
function current_user_can( $v ) { return $GLOBALS['capable']; }
function is_multisite() { return $GLOBALS['multisite']; }
function wp_timezone() { return new DateTimeZone( 'Asia/Tokyo' ); }
function wp_date( $format, $at ) { return ( new DateTimeImmutable( '@' . $at ) )->setTimezone( wp_timezone() )->format( $format ); }
function current_time( $v ) { return wp_date( 'Y-m-d H:i:s', time() ); }
function get_option( $key, $default = false ) { return $GLOBALS['options'][$key] ?? $default; }
function update_option( $key, $value, $autoload = null ) { $GLOBALS['options'][$key] = $value; }
function get_current_user_id() { return 1; }
function wp_get_session_token() { return 'login-fixture'; }
function set_transient( $key, $value, $ttl ) { $GLOBALS['transients'][$key] = $value; }
function delete_transient( $key ) { unset( $GLOBALS['transients'][$key] ); }
function wp_unslash( $v ) { return is_array( $v ) ? array_map( 'wp_unslash', $v ) : $v; }
function sanitize_key( $v ) { return preg_replace( '/[^a-z0-9_-]/', '', $v ); }
function sanitize_text_field( $v ) { return trim( strip_tags( (string) $v ) ); }
function absint( $v ) { return abs( (int) $v ); }
function selected( $a, $b ) { if ( $a === $b ) { echo 'selected="selected"'; } }
function checked( $v ) { if ( $v ) { echo 'checked="checked"'; } }
function disabled( $v ) { if ( $v ) { echo 'disabled="disabled"'; } }
function number_format_i18n( $v ) { return (string) $v; }
function wp_nonce_field( $v ) {}
function check_admin_referer( $v ) {}
function wp_die( $v = '' ) { throw new RuntimeException( 'denied' ); }
function admin_url( $v ) { return 'https://fixture.invalid/wp-admin/' . $v; }
function add_query_arg( $args, $url ) { return $url . '?' . http_build_query( $args ); }
function wp_safe_redirect( $url ) { throw new Login_Redirect( $url ); }
class Login_DB {
	public $prefix = 'wp_'; public $calls = array(); public $rows = array(); public $last_error = ''; public $suppressed = false; public $table = true; public $fail = false;
	public function prepare( $sql, ...$args ) { return array( $sql, $args ); }
	public function esc_like( $v ) { return addcslashes( $v, '_%\\' ); }
	public function suppress_errors( $v ) { $old = $this->suppressed; $this->suppressed = $v; return $old; }
	public function get_var( $q ) { $this->calls[] = $q; return $this->table ? stripslashes( $q[1][0] ) : null; }
	public function get_results( $q, $format ) { $this->calls[] = $q; if ( $this->fail ) { $this->last_error = 'private-database-error'; return null; } return $this->rows; }
}
class IP_Blocker_WAF_Server { public static $path; public static function path() { return self::$path; } }
$wpdb = new Login_DB();
foreach ( array( 'ip-rules', 'server-file', 'sources', 'admin' ) as $file ) { require dirname( __DIR__ ) . '/wordpress-plugin/includes/class-' . $file . '.php'; }
function login_check( $ok, $label ) { ++$GLOBALS['checks']; if ( ! $ok ) { throw new RuntimeException( $label ); } }
function login_rows( $kind, $source, $count = 1, $ip = '9.9.9.9' ) {
	$at = time() - 60;
	$address = 0 === strpos( $source, 'wordfence' ) ? bin2hex( inet_pton( false === strpos( $ip, ':' ) ? '::ffff:' . $ip : $ip ) ) : $ip;
	return array_fill( 0, $count, array( 'address' => $address, 'kind' => $kind, 'seen_at' => 'cloudsecure_login' === $source ? wp_date( 'Y-m-d H:i:s', $at ) : $at + 0.25 ) );
}
function login_render( $source, $settings ) {
	$_GET = array( 'source' => $source, 'show_all' => '1' );
	$m = new ReflectionMethod( IP_Blocker_WAF_Admin::class, 'observations' );
	if ( PHP_VERSION_ID < 80100 ) { $m->setAccessible( true ); }
	ob_start(); $m->invoke( null, $settings ); return ob_get_clean();
}
$sources = array( 'cloudsecure_login', 'wordfence_login', 'wordfence_lockout' );
foreach ( $sources as $source ) {
	$wpdb->calls = array();
	login_check( 'inactive' === IP_Blocker_WAF_Sources::read( $source )->get_error_code() && ! $wpdb->calls, $source . ' inactive without database access' );
}
if ( ! class_exists( 'CloudSecureWP_Login_Log', false ) ) { class CloudSecureWP_Login_Log {} }
define( 'WORDFENCE_VERSION', 'fixture' );
$fixtures = array( 'cloudsecure_login' => array( '2', '3' ), 'wordfence_login' => array( 'loginFailValidUsername', 'loginFailInvalidUsername', 'loginFailPasskey', 'loginFailPasskeyRequired' ), 'wordfence_lockout' => array( 'lockedOut' ) );
foreach ( $fixtures as $source => $kinds ) {
	$all = array();
	foreach ( $kinds as $kind ) { $all = array_merge( $all, login_rows( $kind, $source, 10 ) ); }
	$grouped = IP_Blocker_WAF_Sources::group_bursts( $all, $source, 10, 20 );
	login_check( count( $kinds ) === count( $grouped ), $source . ' results remain separate' );
	foreach ( $grouped as $g ) { login_check( 10 === $g['count'] && ! $g['candidate'], $source . ' distinct outcomes never added to reach threshold' ); }
	$one = IP_Blocker_WAF_Sources::group_bursts( login_rows( $kinds[0], $source ), $source );
	login_check( 1 === $one[0]['count'] && ! $one[0]['candidate'], $source . ' isolated failure not a candidate' );
	$wpdb->rows = login_rows( $kinds[0], $source, 30 ); $wpdb->calls = array();
	$read = IP_Blocker_WAF_Sources::read( $source );
	login_check( 30 === $read[0]['burst_count'] && $read[0]['candidate'] && '9.9.9.9' === $read[0]['ip'], $source . ' repeated records and canonical IP' );
	$query = $wpdb->calls[1];
	login_check( false !== strpos( $query[0], 'ORDER BY id DESC LIMIT 10000' ) && false !== strpos( $query[0], '>= ' ) && false !== strpos( $query[0], '<= ' ), $source . ' bounded query and time period' );
	login_check( ! preg_match( '/\b(username|name|userID|UA|actionData|url|payload|cookie)\b|SELECT\s+\*/i', $query[0] ), $source . ' minimal fields, no account or request data' );
	login_check( ! $wpdb->suppressed, $source . ' suppression restored' );
	$wpdb->table = false;
	login_check( 'unavailable' === IP_Blocker_WAF_Sources::read( $source )->get_error_code(), $source . ' missing table fails closed' ); $wpdb->table = true;
	$wpdb->fail = true;
	$error = IP_Blocker_WAF_Sources::read( $source );
	login_check( 'unavailable' === $error->get_error_code() && false === strpos( $error->get_error_message(), 'private-database-error' ) && ! $wpdb->suppressed, $source . ' schema failure is private' );
	$wpdb->fail = false; $wpdb->last_error = '';
	foreach ( array( 'loginOK', 'loginPasskeyOK', 'logout', 'authFail:rest', 'blocked:waf', 'unknown', '1', '0', '03', '3evil', '', '<script>' ) as $bad ) {
		login_check( array() === IP_Blocker_WAF_Sources::group_bursts( login_rows( $bad, $source ), $source ), $source . ' rejects unknown or successful result ' . $bad );
	}
	$future = login_rows( $kinds[0], $source );
	$future[0]['seen_at'] = 'cloudsecure_login' === $source ? wp_date( 'Y-m-d H:i:s', time() + 3600 ) : time() + 3600;
	login_check( array() === IP_Blocker_WAF_Sources::group_bursts( $future, $source ), $source . ' future dates excluded' );
	$capable = false; $wpdb->calls = array();
	login_check( 'forbidden' === IP_Blocker_WAF_Sources::read( $source )->get_error_code() && ! $wpdb->calls, $source . ' administrator only' ); $capable = true;
	$multisite = true;
	login_check( 'forbidden' === IP_Blocker_WAF_Sources::read( $source )->get_error_code() && ! $wpdb->calls, $source . ' multisite refused' ); $multisite = false;
}
$wpdb->rows = array(); IP_Blocker_WAF_Sources::read( 'cloudsecure_login' );
login_check( 'wp_cloudsecurewp_login_log' === end( $wpdb->calls )[1][0] && false !== strpos( end( $wpdb->calls )[0], 'status IN (2, 3)' ), 'CloudSecure exact table/status filter' );
IP_Blocker_WAF_Sources::read( 'wordfence_login' );
login_check( 'wp_wfLogins' === end( $wpdb->calls )[1][0] && false !== strpos( end( $wpdb->calls )[0], 'fail = 1 AND action IN' ), 'Wordfence exact failure flag and actions' );
IP_Blocker_WAF_Sources::read( 'wordfence_lockout' );
login_check( 'wp_wfHits' === end( $wpdb->calls )[1][0] && 'lockedOut' === end( $wpdb->calls )[1][3], 'Wordfence lockout requests separate from WAF' );
$options['ipbw_settings'] = array( 'sources' => array( 'cloudsecure', 'wordfence' ) );
login_check( array( 'cloudsecure', 'wordfence' ) === IP_Blocker_WAF_Admin::settings()['sources'], 'upgrade never enables login reads' );
$options['ipbw_settings']['sources'] = array( 'wordfence_lockout' );
login_check( array( 'wordfence_lockout' ) === IP_Blocker_WAF_Admin::settings()['sources'], 'single source has a dense index for default selection' );
$settings = IP_Blocker_WAF_Admin::settings(); $wpdb->calls = array();
login_check( false !== strpos( login_render( 'wordfence_login', $settings ), 'This source is disabled.' ) && ! $wpdb->calls, 'disabled login source never queried by screen' );
$_SERVER['REQUEST_METHOD'] = 'POST';
$_POST = array( 'sources' => array( 'cloudsecure_login' => '1', 'wordfence_login' => '1', 'wordfence_lockout' => '1', 'wordfence' => array( '1' ), 'unknown' => '1' ) );
try { IP_Blocker_WAF_Admin::save(); } catch ( Login_Redirect $e ) {}
$settings = IP_Blocker_WAF_Admin::settings();
login_check( $sources === $settings['sources'] && ! $settings['editing'], 'each exact source opt-in saved independently, editing stays off' );
$path = tempnam( sys_get_temp_dir(), 'ipbw-login-render-' ); IP_Blocker_WAF_Server::$path = $path;
try {
	file_put_contents( $path, IP_Blocker_WAF_IP_Rules::generate( array( '9.9.9.9' ) ) );
	foreach ( $fixtures as $source => $kinds ) {
		$wpdb->rows = login_rows( $kinds[0], $source, 30 );
		$html = login_render( $source, $settings );
		login_check( false !== strpos( $html, 'Local security records' ) && false !== strpos( $html, 'is-blocked">Blocked</span>' ) && false !== strpos( $html, 'disabled="disabled"' ), $source . ' preserves managed Blocked status' );
		login_check( false === strpos( $html, 'Wordfence uses retained blocked:waf' ), $source . ' does not show WAF-only explanation' );
	}
	$wpdb->rows = login_rows( '2', 'cloudsecure_login' );
	$html = login_render( 'cloudsecure_login', $settings );
	login_check( false !== strpos( $html, 'authentication policy refusals' ), 'CloudSecure disabled meaning explained' );
	$html = login_render( 'wordfence_lockout', $settings );
	login_check( false !== strpos( $html, 'not the number of lockout decisions' ), 'lockout requests not described as lockout decisions' );
} finally { unlink( $path ); }
echo 'PASS ' . $checks . ' login-source isolation, privacy, consent, query and rendering checks' . PHP_EOL;
