<?php
/** Bounded read-only access to existing provider logs. No request collection. */
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class IP_Blocker_WAF_Sources {
	const LIMIT = 10000;
	const MAX_RESULTS = 200;

	public static function providers() {
		return array(
			'cloudsecure' => 'CloudSecure WP Security — WAF',
			'wordfence' => 'Wordfence — WAF',
			'cloudsecure_login' => 'CloudSecure WP Security — ' . __( 'Login history', 'atshift-ip-blocker' ),
			'wordfence_login' => 'Wordfence — ' . __( 'Login history', 'atshift-ip-blocker' ),
			'wordfence_lockout' => 'Wordfence — ' . __( 'Lockout requests', 'atshift-ip-blocker' ),
		);
	}

	public static function group_bursts( $rows, $provider, $minutes = 10, $threshold = 30 ) {
		if ( ! array_key_exists( $provider, self::providers() ) ) { return array(); }
		$minutes = in_array( $minutes, array( 5, 10, 30 ), true ) ? $minutes : 10;
		$threshold = in_array( $threshold, array( 20, 30, 50, 100 ), true ) ? $threshold : 30;
		$categories = array( 'SQLインジェクション' => 'SQL injection', 'クロスサイトスクリプティング' => 'Cross-site scripting', 'OSコマンドインジェクション' => 'OS command injection', 'コードインジェクション' => 'Code injection', 'メールヘッダインジェクション' => 'Mail header injection' );
		$groups = array();
		foreach ( array_slice( $rows, 0, self::LIMIT ) as $row ) {
			$address = $row['address'] ?? '';
			if ( in_array( $provider, array( 'wordfence', 'wordfence_login', 'wordfence_lockout' ), true ) ) { $address = is_string( $address ) && preg_match( '/^[a-f0-9]{32}$/i', $address ) ? inet_ntop( hex2bin( $address ) ) : ''; }
			$ip = IP_Blocker_WAF_IP_Rules::canonical( $address );
			$kind = $row['kind'] ?? '';
			if ( 'cloudsecure_login' === $provider && is_int( $kind ) ) { $kind = (string) $kind; }
			if ( false === $ip || ! is_string( $kind ) ) { continue; }
			if ( 'cloudsecure' === $provider ) {
				if ( ! isset( $categories[$kind] ) ) { continue; }
				$kind = $categories[$kind];
			} elseif ( 'cloudsecure_login' === $provider ) {
				$statuses = array( '2' => 'Login failed', '3' => 'Login disabled' );
				if ( ! isset( $statuses[$kind] ) ) { continue; }
				$kind = $statuses[$kind];
			} elseif ( 'wordfence_login' === $provider ) {
				$actions = array( 'loginFailValidUsername' => 'Login failed', 'loginFailInvalidUsername' => 'Invalid username', 'loginFailPasskey' => 'Passkey login failed', 'loginFailPasskeyRequired' => 'Passkey required' );
				if ( ! isset( $actions[$kind] ) ) { continue; }
				$kind = $actions[$kind];
			} elseif ( 'wordfence_lockout' === $provider ) {
				if ( 'lockedOut' !== $kind ) { continue; }
				$kind = 'Lockout requests';
			} elseif ( ! preg_match( '/^[a-z][a-z0-9_-]{0,39}$/', $kind ) || in_array( $kind, array( 'blocked', 'logged', 'unknown' ), true ) ) { continue; }
			$seen = $row['seen_at'] ?? null;
			if ( in_array( $provider, array( 'cloudsecure', 'cloudsecure_login' ), true ) ) {
				if ( ! is_string( $seen ) ) { continue; }
				$date = DateTimeImmutable::createFromFormat( '!Y-m-d H:i:s', $seen, wp_timezone() );
				if ( false === $date || $date->format( 'Y-m-d H:i:s' ) !== $seen ) { continue; }
				$seen = $date->getTimestamp();
			} elseif ( is_numeric( $seen ) ) { $seen = (int) $seen; } else { continue; }
			if ( $seen < 1 || $seen > time() ) { continue; }
			$key = $ip . '|' . $kind;
			if ( ! isset( $groups[$key] ) ) { $groups[$key] = array( 'ip' => $ip, 'kind' => $kind, 'times' => array() ); }
			$groups[$key]['times'][] = $seen;
		}
		$result = array();
		foreach ( $groups as $group ) {
			sort( $group['times'], SORT_NUMERIC );
			$left = 0; $peak = 0; $end = 0;
			foreach ( $group['times'] as $right => $at ) {
				while ( $at - $group['times'][$left] > $minutes * 60 ) { ++$left; }
				if ( $right - $left + 1 >= $peak ) { $peak = $right - $left + 1; $end = $at; }
			}
			$result[] = array( 'ip' => $group['ip'], 'kind' => $group['kind'], 'count' => count( $group['times'] ), 'burst_count' => $peak, 'candidate' => $peak >= $threshold, 'burst_end' => wp_date( 'Y-m-d H:i:s', $end ), 'last_seen' => wp_date( 'Y-m-d H:i:s', max( $group['times'] ) ) );
		}
		usort( $result, static function ( $a, $b ) { return $b['burst_count'] <=> $a['burst_count'] ?: strcmp( $b['last_seen'], $a['last_seen'] ); } );
		return array_slice( $result, 0, self::MAX_RESULTS );
	}

	public static function read( $provider, $hours = 24, $minutes = 10, $threshold = 30 ) {
		global $wpdb;
		if ( ! current_user_can( 'manage_options' ) || is_multisite() ) {
			return new WP_Error( 'forbidden', __( 'Administrator access on a single-site installation is required.', 'atshift-ip-blocker' ) );
		}
		if ( ! array_key_exists( $provider, self::providers() ) ) {
			return new WP_Error( 'provider', __( 'Unsupported log source.', 'atshift-ip-blocker' ) );
		}
		$hours = in_array( $hours, array( 24, 168, 720 ), true ) ? $hours : 24;
		if ( ( 'cloudsecure' === $provider && ! class_exists( 'CloudSecureWP_Waf', false ) ) || ( 'cloudsecure_login' === $provider && ! class_exists( 'CloudSecureWP_Login_Log', false ) ) || ( in_array( $provider, array( 'wordfence', 'wordfence_login', 'wordfence_lockout' ), true ) && ! defined( 'WORDFENCE_VERSION' ) ) ) {
			return new WP_Error( 'inactive', __( 'The selected provider is not active.', 'atshift-ip-blocker' ) );
		}
		$previous = $wpdb->suppress_errors( true );
		try {
			$tables = array( 'cloudsecure' => 'cloudsecurewp_waf_log', 'cloudsecure_login' => 'cloudsecurewp_login_log', 'wordfence' => 'wfHits', 'wordfence_login' => 'wfLogins', 'wordfence_lockout' => 'wfHits' );
			$table = $wpdb->prefix . $tables[$provider];
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Read-only schema check for an enabled provider; it can be removed or upgraded outside this plugin.
			if ( $table !== $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $table ) ) ) ) {
				return new WP_Error( 'unavailable', __( 'The provider log table is unavailable.', 'atshift-ip-blocker' ) );
			}
			if ( 'cloudsecure' === $provider ) {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Explicit administrator refresh of bounded, live third-party records; never cache or copy raw IP observations.
				$rows = $wpdb->get_results( $wpdb->prepare(
					'SELECT ip AS address, access_at AS seen_at, attack AS kind FROM (SELECT ip, access_at, attack FROM %i ORDER BY id DESC LIMIT 10000) AS recent WHERE access_at >= %s AND access_at <= %s',
					$table, wp_date( 'Y-m-d H:i:s', time() - $hours * HOUR_IN_SECONDS ), current_time( 'mysql' )
				), ARRAY_A );
			} elseif ( 'cloudsecure_login' === $provider ) {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Explicit bounded refresh; only login result, time and IP are selected, never account names.
				$rows = $wpdb->get_results( $wpdb->prepare(
					'SELECT ip AS address, login_at AS seen_at, status AS kind FROM (SELECT ip, login_at, status FROM %i ORDER BY id DESC LIMIT 10000) AS recent WHERE login_at >= %s AND login_at <= %s AND status IN (2, 3)',
					$table, wp_date( 'Y-m-d H:i:s', time() - $hours * HOUR_IN_SECONDS ), current_time( 'mysql' )
				), ARRAY_A );
			} elseif ( 'wordfence_login' === $provider ) {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Failures only, without usernames, account IDs or User-Agent values; all other action types are excluded.
				$rows = $wpdb->get_results( $wpdb->prepare(
					'SELECT HEX(IP) AS address, ctime AS seen_at, action AS kind FROM (SELECT IP, ctime, fail, action FROM %i ORDER BY id DESC LIMIT 10000) AS recent WHERE ctime >= %d AND ctime <= %d AND fail = 1 AND action IN (%s, %s, %s, %s)',
					$table, time() - $hours * HOUR_IN_SECONDS, time(), 'loginFailValidUsername', 'loginFailInvalidUsername', 'loginFailPasskey', 'loginFailPasskeyRequired'
				), ARRAY_A );
			} elseif ( 'wordfence_lockout' === $provider ) {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Read requests tagged as locked out, not cumulative counters or generic blocks. No join or cross-source summation.
				$rows = $wpdb->get_results( $wpdb->prepare(
					'SELECT HEX(IP) AS address, ctime AS seen_at, action AS kind FROM (SELECT IP, ctime, action FROM %i ORDER BY id DESC LIMIT 10000) AS recent WHERE ctime >= %d AND ctime <= %d AND action = %s',
					$table, time() - $hours * HOUR_IN_SECONDS, time(), 'lockedOut'
				), ARRAY_A );
			} else {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Bounded provider refresh; JSON extraction returns only the classification, never request payloads.
				$rows = $wpdb->get_results( $wpdb->prepare(
					"SELECT HEX(IP) AS address, ctime AS seen_at, LEFT(JSON_UNQUOTE(JSON_EXTRACT(CASE WHEN JSON_VALID(actionData) THEN actionData ELSE '{}' END, '$.category')), 41) AS kind FROM (SELECT IP, ctime, action, actionData FROM %i ORDER BY id DESC LIMIT 10000) AS recent WHERE ctime >= %d AND ctime <= %d AND action = %s",
					$table, time() - $hours * HOUR_IN_SECONDS, time(), 'blocked:waf'
				), ARRAY_A );
			}
			if ( '' !== $wpdb->last_error || ! is_array( $rows ) ) {
				return new WP_Error( 'unavailable', __( 'The provider log could not be read. No raw database details are shown.', 'atshift-ip-blocker' ) );
			}
			return self::group_bursts( $rows, $provider, $minutes, $threshold );
		} catch ( Throwable $error ) {
			return new WP_Error( 'unavailable', __( 'The provider log could not be read. No raw database details are shown.', 'atshift-ip-blocker' ) );
		} finally {
			$wpdb->suppress_errors( $previous );
		}
	}
}
