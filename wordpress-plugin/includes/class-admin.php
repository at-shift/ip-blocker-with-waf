<?php
/** Administrator-only log review, preview and apply workflow. */
if ( ! defined( 'ABSPATH' ) ) { exit; }

class IP_Blocker_WAF_Admin {
	const SETTINGS = 'ipbw_settings';

	public static function init() {
		add_action( 'admin_menu', array( __CLASS__, 'menu' ) );
		add_action( 'admin_enqueue_scripts', array( __CLASS__, 'assets' ) );
		add_action( 'admin_post_ipbw_save', array( __CLASS__, 'save' ) );
		add_action( 'admin_post_ipbw_apply', array( __CLASS__, 'apply' ) );
		add_action( 'admin_post_ipbw_backup', array( __CLASS__, 'download_backup' ) );
		add_action( 'admin_post_ipbw_resume_measurement', array( __CLASS__, 'resume_measurement' ) );
	}

	public static function require_admin() {
		if ( ! current_user_can( 'manage_options' ) || is_multisite() ) {
			wp_die( esc_html__( 'Administrator access on a single-site installation is required.', 'atshift-ip-blocker' ), '', array( 'response' => 403 ) );
		}
	}

	public static function settings() {
		$raw = get_option( self::SETTINGS, array() );
		$raw = is_array( $raw ) ? $raw : array();
		$sources = is_array( $raw['sources'] ?? null ) ? array_values( array_intersect( array_keys( IP_Blocker_WAF_Sources::providers() ), $raw['sources'] ) ) : array();
		return array( 'sources' => $sources, 'editing' => '1' === ( $raw['editing'] ?? '0' ), 'protected' => is_string( $raw['protected'] ?? null ) ? substr( $raw['protected'], 0, 6000 ) : '', 'threshold' => in_array( $raw['threshold'] ?? 0, array( 20, 30, 50, 100 ), true ) ? $raw['threshold'] : 30, 'minutes' => in_array( $raw['minutes'] ?? 0, array( 5, 10, 30 ), true ) ? $raw['minutes'] : 10 );
	}

	public static function menu() {
		add_menu_page( 'atshift IP Blocker', 'atshift IP Blocker', 'manage_options', 'atshift-ip-blocker', array( __CLASS__, 'render' ), 'dashicons-shield', 82 );
	}

	public static function assets( $hook ) {
		if ( 'toplevel_page_atshift-ip-blocker' !== $hook || ! current_user_can( 'manage_options' ) ) { return; }
		wp_enqueue_style( 'ipbw', plugins_url( 'assets/admin.css', IP_BLOCKER_WAF_FILE ), array( 'dashicons' ), IP_BLOCKER_WAF_VERSION );
		wp_enqueue_script( 'ipbw', plugins_url( 'assets/admin.js', IP_BLOCKER_WAF_FILE ), array(), IP_BLOCKER_WAF_VERSION, true );
	}

	private static function url( $tab ) { return add_query_arg( array( 'page' => 'atshift-ip-blocker', 'tab' => $tab ), admin_url( 'admin.php' ) ); }
	private static function session_key( $kind ) { return 'ipbw_' . $kind . '_' . substr( hash( 'sha256', get_current_user_id() . '|' . wp_get_session_token() ), 0, 32 ); }
	private static function notice( $message, $error = false ) {
		set_transient( 'ipbw_notice_' . get_current_user_id(), array( 'text' => $message, 'error' => $error ), 60 );
	}
	private static function post() {
		self::require_admin();
		if ( 'POST' !== sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ?? '' ) ) ) { wp_die( '', '', array( 'response' => 405 ) ); }
	}

	public static function save() {
		self::post();
		check_admin_referer( 'ipbw_save' );
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Validate exact IPs below; lossy sanitization could turn invalid input into a different address.
		$protected = isset( $_POST['protected'] ) && is_string( $_POST['protected'] ) ? wp_unslash( $_POST['protected'] ) : '';
		$lines = strlen( $protected ) <= 6000 ? preg_split( '/\R/', trim( $protected ) ) : array_fill( 0, 51, '' );
		$ips = array();
		foreach ( $lines as $line ) {
			if ( '' === trim( $line ) ) { continue; }
			$ip = IP_Blocker_WAF_IP_Rules::canonical( $line );
			if ( false === $ip || count( $lines ) > 50 ) { wp_die( esc_html__( 'Enter no more than 50 valid protected IP addresses.', 'atshift-ip-blocker' ) ); }
			$ips[] = $ip;
		}
		if ( count( $lines ) > 50 ) { wp_die( esc_html__( 'Enter no more than 50 valid protected IP addresses.', 'atshift-ip-blocker' ) ); }
		$sources = array();
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Only known provider keys with the exact value '1' are accepted below; do not coerce malformed consent flags.
		$posted = is_array( $_POST['sources'] ?? null ) ? wp_unslash( $_POST['sources'] ) : array();
		foreach ( IP_Blocker_WAF_Sources::providers() as $key => $name ) {
			if ( '1' === ( $posted[$key] ?? '' ) ) { $sources[] = $key; }
		}
		$threshold = is_string( $_POST['threshold'] ?? null ) ? intval( wp_unslash( $_POST['threshold'] ), 10 ) : 30;
		$minutes = is_string( $_POST['minutes'] ?? null ) ? intval( wp_unslash( $_POST['minutes'] ), 10 ) : 10;
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Exact opt-in flag; never coerce malformed values into consent.
		$editing = '1' === wp_unslash( $_POST['editing'] ?? '' ) ? '1' : '0';
		update_option( self::SETTINGS, array( 'sources' => $sources, 'protected' => implode( "\n", array_unique( $ips ) ), 'editing' => $editing, 'threshold' => in_array( $threshold, array( 20, 30, 50, 100 ), true ) ? $threshold : 30, 'minutes' => in_array( $minutes, array( 5, 10, 30 ), true ) ? $minutes : 10 ), false );
		delete_transient( self::session_key( 'plan' ) );
		$guidance = self::external_waf_guidance( self::settings() );
		self::notice( trim( __( 'Settings saved.', 'atshift-ip-blocker' ) . ' ' . $guidance ) );
		wp_safe_redirect( self::url( 'connections' ) ); exit;
	}

	public static function download_backup() {
		self::post();
		check_admin_referer( 'ipbw_backup' );
		$content = null;
		if ( isset( $_POST['backup_id'] ) ) {
			$id = is_string( $_POST['backup_id'] ) ? sanitize_key( wp_unslash( $_POST['backup_id'] ) ) : '';
			$backups = get_option( IP_Blocker_WAF_Server::BACKUPS, array() );
			foreach ( is_array( $backups ) ? array_slice( $backups, -3 ) : array() as $backup ) {
				if ( $id === ( $backup['id'] ?? null ) && is_string( $backup['content'] ?? null ) && strlen( $backup['content'] ) <= 131072 && hash_equals( $backup['sha256'] ?? '', hash( 'sha256', $backup['content'] ) ) ) { $content = $backup['content']; }
			}
			if ( null === $content ) { wp_die( esc_html__( 'Backup not found.', 'atshift-ip-blocker' ) ); }
		} else {
			$path = IP_Blocker_WAF_Server::path();
			if ( is_wp_error( $path ) ) { wp_die( esc_html( $path->get_error_message() ) ); }
			$content = IP_Blocker_WAF_Server_File::read( $path );
			if ( is_wp_error( $content ) ) { wp_die( esc_html( $content->get_error_message() ) ); }
			set_transient( self::session_key( 'backup_ready' ), hash( 'sha256', $content ), 600 );
		}
		nocache_headers();
		header( 'Content-Type: text/plain; charset=UTF-8' );
		header( 'Content-Disposition: attachment; filename="htaccess-backup-' . gmdate( 'Ymd-His' ) . '.txt"' );
		header( 'X-Content-Type-Options: nosniff' );
		echo $content; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- exact administrator-requested attachment.
		exit;
	}

	public static function apply() {
		self::post();
		check_admin_referer( 'ipbw_apply' );
		$settings = self::settings();
		$plan = get_transient( self::session_key( 'plan' ) );
		$downloaded = get_transient( self::session_key( 'backup_ready' ) );
		if ( ! $settings['editing'] ) {
			self::notice( __( 'Enable server editing in Connections first.', 'atshift-ip-blocker' ), true );
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Both acknowledgements must be the exact checkbox value, not a sanitized approximation.
		} elseif ( '1' !== wp_unslash( $_POST['recovery_confirmed'] ?? '' ) || '1' !== wp_unslash( $_POST['address_confirmed'] ?? '' ) ) {
			self::notice( __( 'Both address attribution and independent recovery access must be confirmed.', 'atshift-ip-blocker' ), true );
		} elseif ( ! is_array( $plan ) ) {
			self::notice( __( 'The preview expired or was already used. Create a new preview.', 'atshift-ip-blocker' ), true );
		} elseif ( ! is_string( $downloaded ) || ! hash_equals( $plan['hash'] ?? '', $downloaded ) ) {
			self::notice( __( 'Download the current .htaccess backup from this preview before applying. An old or expired download cannot be used.', 'atshift-ip-blocker' ), true );
		} else {
			delete_transient( self::session_key( 'plan' ) );
			delete_transient( self::session_key( 'backup_ready' ) );
			$result = IP_Blocker_WAF_Server::apply_plan( $plan, IP_Blocker_WAF_IP_Rules::protected_addresses( $settings['protected'] ) );
			self::notice( is_wp_error( $result ) ? $result->get_error_message() : __( 'Server settings updated and the site self-check passed. This does not prove that a selected remote IP was blocked.', 'atshift-ip-blocker' ), is_wp_error( $result ) );
		}
		wp_safe_redirect( self::url( 'rules' ) ); exit;
	}

	public static function resume_measurement() {
		self::post();
		check_admin_referer( 'ipbw_resume_measurement' );
		$result = IP_Blocker_WAF_Server::resume_measurement();
		self::notice( is_wp_error( $result ) ? $result->get_error_message() : __( 'SDN measurement resumed. Interrupted windows remain indeterminate; the SDN mode and assignment were not changed.', 'atshift-ip-blocker' ), is_wp_error( $result ) );
		wp_safe_redirect( self::url( 'rules' ) ); exit;
	}

	private static function preview( $before, $settings ) {
		self::post();
		check_admin_referer( 'ipbw_preview' );
		if ( ! $settings['editing'] ) { return new WP_Error( 'disabled', __( 'Enable server editing in Connections first.', 'atshift-ip-blocker' ) ); }
		$state = IP_Blocker_WAF_IP_Rules::inspect( $before );
		if ( is_wp_error( $state ) ) { return $state; }
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Strict exact-IP validation below rejects malformed addresses without rewriting them.
		$manual = isset( $_POST['manual_ips'] ) && is_string( $_POST['manual_ips'] ) ? wp_unslash( $_POST['manual_ips'] ) : '';
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Each selected address is strictly validated before preview storage or filesystem use.
		$selected = is_array( $_POST['selected_ips'] ?? null ) ? wp_unslash( $_POST['selected_ips'] ) : array();
		$intent = sanitize_key( wp_unslash( $_POST['intent'] ?? '' ) );
		if ( strlen( $manual ) > 6000 || count( $selected ) > 50 ) { return new WP_Error( 'limit', __( 'Enter no more than 50 exact public IP addresses, one per line.', 'atshift-ip-blocker' ) ); }
		$values = array_merge( $selected, '' === trim( $manual ) ? array() : preg_split( '/\R/', trim( $manual ) ) );
		if ( 'add' === $intent && empty( $values ) ) { return new WP_Error( 'empty', __( 'Select at least one repeated candidate.', 'atshift-ip-blocker' ) ); }
		if ( 'add' === $intent ) { $values = array_values( array_unique( array_merge( $state['ips'], $values ), SORT_REGULAR ) ); }
		$ips = IP_Blocker_WAF_IP_Rules::validate( $values, IP_Blocker_WAF_IP_Rules::protected_addresses( $settings['protected'] ) );
		if ( is_wp_error( $ips ) ) { return $ips; }
		$after = IP_Blocker_WAF_IP_Rules::compose( $before, $ips );
		if ( is_wp_error( $after ) ) { return $after; }
		$plan = array( 'hash' => hash( 'sha256', $before ), 'ips' => $ips, 'at' => time() );
		if ( ! set_transient( self::session_key( 'plan' ), $plan, 600 ) ) { return new WP_Error( 'plan', __( 'The preview could not be saved.', 'atshift-ip-blocker' ) ); }
		return array( 'current' => IP_Blocker_WAF_IP_Rules::generate( $state['ips'] ), 'next' => IP_Blocker_WAF_IP_Rules::generate( $ips ), 'count' => count( $ips ) );
	}

	public static function render() {
		self::require_admin();
		nocache_headers();
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only navigation after a capability check; writes use separate nonce-protected POST handlers.
		$tab = sanitize_key( wp_unslash( $_GET['tab'] ?? '' ) );
		$tab = in_array( $tab, array( 'observations', 'rules', 'connections' ), true ) ? $tab : 'observations';
		$settings = self::settings();
		?><div class="wrap ipbw-wrap">
			<header class="ipbw-header"><h1><span class="dashicons dashicons-shield" aria-hidden="true"></span> atshift IP Blocker</h1><span class="ipbw-badge">v<?php echo esc_html( IP_BLOCKER_WAF_VERSION ); ?></span></header>
			<nav class="ipbw-nav" aria-label="<?php esc_attr_e( 'Plugin views', 'atshift-ip-blocker' ); ?>">
				<?php foreach ( array( 'observations' => __( 'Security observations', 'atshift-ip-blocker' ), 'rules' => __( 'Server blocks', 'atshift-ip-blocker' ), 'connections' => __( 'Connections & safety', 'atshift-ip-blocker' ) ) as $key => $label ) : ?>
					<a href="<?php echo esc_url( self::url( $key ) ); ?>" <?php if ( $tab === $key ) { echo 'aria-current="page"'; } ?>><?php echo esc_html( $label ); ?></a>
				<?php endforeach; ?>
			</nav>
			<?php
			$notice = get_transient( 'ipbw_notice_' . get_current_user_id() );
			delete_transient( 'ipbw_notice_' . get_current_user_id() );
			if ( is_array( $notice ) ) { self::message( $notice['text'], $notice['error'] ); }
			if ( 'connections' === $tab ) { self::connections( $settings ); }
			elseif ( 'rules' === $tab ) { self::rules( $settings ); }
			else { self::observations( $settings ); }
			?>
		</div><?php
	}

	private static function message( $text, $error = false ) { ?><p role="status" class="ipbw-message<?php echo $error ? ' is-error' : ''; ?>"><?php echo esc_html( $text ); ?></p><?php }
	private static function external_waf_guidance( $settings ) {
		if ( ! in_array( 'cloudsecure', $settings['sources'], true ) || ! class_exists( 'Atshift_Semantic_Deterrence_Storage', false ) || ! is_callable( array( 'Atshift_Semantic_Deterrence_Storage', 'get_settings' ) ) ) { return ''; }
		$sd_settings = Atshift_Semantic_Deterrence_Storage::get_settings();
		if ( '1' === ( $sd_settings['external_waf_enabled'] ?? '0' ) ) { return ''; }
		return __( 'For optional CloudSecure / BBQ reference observations in Semantic Deterrence, open Semantic Deterrence → Settings → Advanced Settings → External WAF Reference Observations, select Enable external WAF integration, and save settings. IP blocking works independently of this setting.', 'atshift-ip-blocker' );
	}
	private static function classification( $kind ) {
		$labels = array( 'SQL injection' => __( 'SQL injection', 'atshift-ip-blocker' ), 'Cross-site scripting' => __( 'Cross-site scripting', 'atshift-ip-blocker' ), 'OS command injection' => __( 'OS command injection', 'atshift-ip-blocker' ), 'Code injection' => __( 'Code injection', 'atshift-ip-blocker' ), 'Mail header injection' => __( 'Mail header injection', 'atshift-ip-blocker' ), 'Login failed' => __( 'Login failed', 'atshift-ip-blocker' ), 'Login disabled' => __( 'Login disabled', 'atshift-ip-blocker' ), 'Invalid username' => __( 'Invalid username', 'atshift-ip-blocker' ), 'Passkey login failed' => __( 'Passkey login failed', 'atshift-ip-blocker' ), 'Passkey required' => __( 'Passkey required', 'atshift-ip-blocker' ), 'Lockout requests' => __( 'Lockout requests', 'atshift-ip-blocker' ) );
		return $labels[$kind] ?? $kind;
	}
	private static function button( $label, $icon = 'arrow-right-alt2', $name = '' ) { ?><button class="button button-primary" type="submit" <?php if ( $name ) { echo 'name="' . esc_attr( $name ) . '" value="1"'; } ?>><span class="dashicons dashicons-<?php echo esc_attr( $icon ); ?>" aria-hidden="true"></span> <?php echo esc_html( $label ); ?></button><?php }

	private static function observations( $settings ) {
		$providers = IP_Blocker_WAF_Sources::providers();
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only local view filter, allowlisted below.
		$source = sanitize_key( wp_unslash( $_GET['source'] ?? '' ) );
		$source = isset( $providers[$source] ) ? $source : ( $settings['sources'][0] ?? 'cloudsecure' );
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only period filter, restricted to three supported values.
		$hours = isset( $_GET['hours'] ) ? absint( wp_unslash( $_GET['hours'] ) ) : 24;
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Exact read-only checkbox flag; no write action is performed.
		$show_all = '1' === wp_unslash( $_GET['show_all'] ?? '' );
		$hours = in_array( $hours, array( 24, 168, 720 ), true ) ? $hours : 24;
		?><section class="ipbw-section"><h2><?php esc_html_e( 'Local security records', 'atshift-ip-blocker' ); ?></h2>
		<form method="get" class="ipbw-toolbar"><input type="hidden" name="page" value="atshift-ip-blocker"><input type="hidden" name="tab" value="observations">
		<label><?php esc_html_e( 'Source', 'atshift-ip-blocker' ); ?> <select name="source"><?php foreach ( $providers as $key => $name ) : ?><option value="<?php echo esc_attr( $key ); ?>" <?php selected( $source, $key ); ?>><?php echo esc_html( $name ); ?></option><?php endforeach; ?></select></label>
		<label><?php esc_html_e( 'Period', 'atshift-ip-blocker' ); ?> <select name="hours"><?php foreach ( array( 24 => __( '24 hours', 'atshift-ip-blocker' ), 168 => __( '7 days', 'atshift-ip-blocker' ), 720 => __( '30 days', 'atshift-ip-blocker' ) ) as $key => $label ) : ?><option value="<?php echo esc_attr( $key ); ?>" <?php selected( $hours, $key ); ?>><?php echo esc_html( $label ); ?></option><?php endforeach; ?></select></label>
		<label><input type="checkbox" name="show_all" value="1" <?php checked( $show_all ); ?>> <?php esc_html_e( 'Include below-threshold groups', 'atshift-ip-blocker' ); ?></label>
		<?php self::button( __( 'Read logs', 'atshift-ip-blocker' ), 'update' ); ?></form>
		<p class="ipbw-meta"><?php esc_html_e( 'Up to 10,000 retained rows and 200 IP/classification groups. Counts are source-specific records, not confirmed attacks. No automatic polling or external sharing.', 'atshift-ip-blocker' ); ?></p>
		<?php
		if ( ! in_array( $source, $settings['sources'], true ) ) { self::message( __( 'This source is disabled. Enable it in Connections & safety to read its IP records.', 'atshift-ip-blocker' ) ); echo '</section>'; return; }
		$rows = IP_Blocker_WAF_Sources::read( $source, $hours, $settings['minutes'], $settings['threshold'] );
		if ( is_wp_error( $rows ) ) { self::message( $rows->get_error_message(), true ); echo '</section>'; return; }
		if ( ! $show_all ) { $rows = array_filter( $rows, static function ( $row ) { return $row['candidate']; } ); }
		/* translators: 1: minimum record count, 2: rolling window duration in minutes. */
		self::message( sprintf( __( 'Candidate threshold: %1$d records of the same classification from the same IP within any %2$d-minute window in this period. This is not proof of identical payloads or an attack.', 'atshift-ip-blocker' ), $settings['threshold'], $settings['minutes'] ) );
		$source_notes = array(
			'cloudsecure' => __( 'CloudSecure retained detections may include records that were not blocked.', 'atshift-ip-blocker' ),
			'wordfence' => __( 'Wordfence uses retained blocked:waf records with a valid category. Generic blocks, learning-mode logs and unknown categories are not combined into candidates.', 'atshift-ip-blocker' ),
			'cloudsecure_login' => __( 'Only failed or disabled logins are counted separately. Disabled can include authentication policy refusals; it does not prove a brute-force attack. Successful and unknown results are excluded.', 'atshift-ip-blocker' ),
			'wordfence_login' => __( 'Only supported failed login actions are counted by result. Successful logins, logouts and unknown actions are excluded. Failures can be input mistakes; no automatic blocking occurs.', 'atshift-ip-blocker' ),
			'wordfence_lockout' => __( 'Counts are requests recorded during lockout, not the number of lockout decisions. They are not added to login failures or WAF detections.', 'atshift-ip-blocker' ),
		);
		self::message( $source_notes[$source] );
		$protected = IP_Blocker_WAF_IP_Rules::protected_addresses( $settings['protected'] );
		// Read the current managed section once; retained security records do not prove a server block.
		$path = IP_Blocker_WAF_Server::path();
		$content = is_wp_error( $path ) ? $path : IP_Blocker_WAF_Server_File::read( $path );
		$state = is_wp_error( $content ) ? $content : IP_Blocker_WAF_IP_Rules::inspect( $content );
		$blocked_ips = is_wp_error( $state ) ? array() : $state['ips'];
		if ( is_wp_error( $state ) ) { self::message( $state->get_error_message(), true ); }
		?><form method="post" action="<?php echo esc_url( self::url( 'rules' ) ); ?>"><?php wp_nonce_field( 'ipbw_preview' ); ?><input type="hidden" name="ipbw_preview" value="1"><input type="hidden" name="intent" value="add">
		<table class="widefat ipbw-table"><thead><tr><th><?php esc_html_e( 'Select', 'atshift-ip-blocker' ); ?></th><th>IP</th><th><?php esc_html_e( 'Classification', 'atshift-ip-blocker' ); ?></th><th><?php esc_html_e( 'Records', 'atshift-ip-blocker' ); ?></th><th><?php esc_html_e( 'Peak in window', 'atshift-ip-blocker' ); ?></th><th><?php esc_html_e( 'Last seen', 'atshift-ip-blocker' ); ?></th><th><?php esc_html_e( 'Eligibility', 'atshift-ip-blocker' ); ?></th></tr></thead><tbody>
		<?php foreach ( $rows as $row ) :
			$public = false !== IP_Blocker_WAF_IP_Rules::public_address( $row['ip'] ) && ! in_array( $row['ip'], $protected, true );
			$blocked = in_array( IP_Blocker_WAF_IP_Rules::canonical( $row['ip'] ), $blocked_ips, true );
			$eligible = $public && $row['candidate'] && ! $blocked;
			$badge_class = $blocked ? ' is-blocked' : ( $eligible ? '' : ' is-protected' );
			$badge_label = $blocked ? __( 'Blocked', 'atshift-ip-blocker' ) : ( $eligible ? __( 'Review required', 'atshift-ip-blocker' ) : ( $public ? __( 'Below threshold', 'atshift-ip-blocker' ) : __( 'Protected / non-public', 'atshift-ip-blocker' ) ) );
			/* translators: %s: exact IP address to select for manual review. */
			$select_label = sprintf( __( 'Select %s', 'atshift-ip-blocker' ), $row['ip'] );
		?>
		<tr><td data-label="<?php esc_attr_e( 'Select', 'atshift-ip-blocker' ); ?>"><input type="checkbox" name="selected_ips[]" value="<?php echo esc_attr( $row['ip'] ); ?>" aria-label="<?php echo esc_attr( $select_label ); ?>" <?php disabled( ! $eligible ); ?>></td><td data-label="IP"><code><?php echo esc_html( $row['ip'] ); ?></code></td><td data-label="<?php esc_attr_e( 'Classification', 'atshift-ip-blocker' ); ?>"><?php echo esc_html( self::classification( $row['kind'] ) ); ?></td><td data-label="<?php esc_attr_e( 'Records', 'atshift-ip-blocker' ); ?>"><?php echo esc_html( number_format_i18n( $row['count'] ) ); ?></td><td data-label="<?php esc_attr_e( 'Peak in window', 'atshift-ip-blocker' ); ?>"><strong><?php echo esc_html( number_format_i18n( $row['burst_count'] ) ); ?></strong><br><small><?php echo esc_html( $row['burst_end'] ); ?></small></td><td data-label="<?php esc_attr_e( 'Last seen', 'atshift-ip-blocker' ); ?>"><?php echo esc_html( $row['last_seen'] ); ?></td><td data-label="<?php esc_attr_e( 'Eligibility', 'atshift-ip-blocker' ); ?>"><span class="ipbw-badge<?php echo esc_attr( $badge_class ); ?>"><?php echo esc_html( $badge_label ); ?></span></td></tr>
		<?php endforeach; ?>
		<?php if ( empty( $rows ) ) : ?><tr><td colspan="7"><?php esc_html_e( 'No matching groups for this period and threshold.', 'atshift-ip-blocker' ); ?></td></tr><?php endif; ?>
		</tbody></table><div class="ipbw-actions"><?php self::button( __( 'Preview selected IP blocks', 'atshift-ip-blocker' ) ); ?></div></form></section><?php
	}

	private static function rules( $settings ) {
		?><section class="ipbw-section"><h2><?php esc_html_e( 'Managed server blocks', 'atshift-ip-blocker' ); ?></h2><?php
		$path = IP_Blocker_WAF_Server::path();
		$content = is_wp_error( $path ) ? $path : IP_Blocker_WAF_Server_File::read( $path );
		$state = is_wp_error( $content ) ? $content : IP_Blocker_WAF_IP_Rules::inspect( $content );
		if ( is_wp_error( $state ) ) { self::message( $state->get_error_message(), true ); echo '</section>'; self::recovery_history(); return; }
		if ( ! $settings['editing'] ) { self::message( __( 'Server editing is disabled. Viewing does not change the file.', 'atshift-ip-blocker' ) ); }
		self::message( __( 'Only this plugin\'s managed section is edited. Existing manual deny rules remain outside its control. Blocks remain after deactivation or uninstall.', 'atshift-ip-blocker' ) );
		$measurement_status = IP_Blocker_WAF_Server::measurement_status();
		if ( is_wp_error( $measurement_status ) ) {
			self::message( $measurement_status->get_error_message(), true );
			if ( 'measurement_pending' === $measurement_status->get_error_code() ) {
				?><form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>"><input type="hidden" name="action" value="ipbw_resume_measurement"><?php wp_nonce_field( 'ipbw_resume_measurement' ); ?><?php self::button( __( 'Resume SDN measurement', 'atshift-ip-blocker' ), 'update' ); ?></form><?php
			}
		} elseif ( IP_Blocker_WAF_Server::has_measurement_api() ) {
			self::message( __( 'SDN stays active. Undecided observation windows overlapping a server change are conservatively counted as indeterminate due to site-side restriction, not as deterrence success. No IP addresses are copied to SDN or shared.', 'atshift-ip-blocker' ) );
		}
		if ( 'POST' === sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ?? '' ) ) ) {
			$preview = self::preview( $content, $settings );
			if ( is_wp_error( $preview ) ) { self::message( $preview->get_error_message(), true ); }
			else { self::render_preview( $preview ); }
		}
		?><form method="post" action="<?php echo esc_url( self::url( 'rules' ) ); ?>"><?php wp_nonce_field( 'ipbw_preview' ); ?><input type="hidden" name="ipbw_preview" value="1"><input type="hidden" name="intent" value="replace">
		<label class="ipbw-label" for="ipbw-addresses"><?php esc_html_e( 'Managed IP list', 'atshift-ip-blocker' ); ?></label><textarea id="ipbw-addresses" name="manual_ips" rows="7" spellcheck="false" placeholder="IPv4 / IPv6"><?php echo esc_textarea( implode( "\n", $state['ips'] ) ); ?></textarea>
		<div class="ipbw-actions"><?php self::button( __( 'Preview replacement list', 'atshift-ip-blocker' ) ); ?></div></form></section><?php
		self::recovery_history();
	}

	private static function recovery_history() {
		$backups = get_option( IP_Blocker_WAF_Server::BACKUPS, array() );
		if ( is_array( $backups ) && $backups ) { ?><section class="ipbw-section"><h2><?php esc_html_e( 'Recovery history', 'atshift-ip-blocker' ); ?></h2><ul><?php foreach ( array_reverse( array_slice( $backups, -3 ) ) as $backup ) : ?><li><time><?php echo esc_html( wp_date( 'Y-m-d H:i:s', (int) $backup['at'] ) ); ?></time> <code><?php echo esc_html( substr( $backup['sha256'], 0, 16 ) ); ?></code><form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>"><input type="hidden" name="action" value="ipbw_backup"><input type="hidden" name="backup_id" value="<?php echo esc_attr( $backup['id'] ); ?>"><?php wp_nonce_field( 'ipbw_backup' ); ?><?php self::button( __( 'Download backup', 'atshift-ip-blocker' ), 'download' ); ?></form></li><?php endforeach; ?></ul></section><?php }
	}

	private static function render_preview( $preview ) {
		?><div class="ipbw-preview"><h3><?php esc_html_e( 'Change preview', 'atshift-ip-blocker' ); ?></h3><div class="ipbw-diff"><div><h4><?php esc_html_e( 'Current managed section', 'atshift-ip-blocker' ); ?></h4><pre><?php echo esc_html( $preview['current'] ?: __( '(empty)', 'atshift-ip-blocker' ) ); ?></pre></div><div><h4><?php esc_html_e( 'Proposed managed section', 'atshift-ip-blocker' ); ?></h4><pre><?php echo esc_html( $preview['next'] ?: __( '(remove managed section)', 'atshift-ip-blocker' ) ); ?></pre></div></div>
		<section class="ipbw-safety-step" aria-labelledby="ipbw-verify-title"><h4 id="ipbw-verify-title"><?php esc_html_e( '1. Verify the IP addresses', 'atshift-ip-blocker' ); ?></h4>
		<ol class="ipbw-verification"><li><?php esc_html_e( 'Compare the selected IPs and request times with your hosting access logs. If you use a CDN or reverse proxy, ask your host which client IP Apache uses for .htaccess rules and how trusted proxies are configured. Do not rely on X-Forwarded-For or CF-Connecting-IP alone.', 'atshift-ip-blocker' ); ?></li>
		<li><?php esc_html_e( 'Check the provider\'s published IP ranges and look up the network operator (ASN / WHOIS). An operator name alone does not identify an attacker or prove that an IP is not shared. If attribution is uncertain, do not block the IP.', 'atshift-ip-blocker' ); ?></li></ol>
		<?php // phpcs:disable PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- User-initiated reference hyperlinks only: no remote asset is embedded, fetched or given an observed IP. ?>
		<p class="ipbw-reference-links"><a href="https://www.cloudflare.com/ips/" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Cloudflare IP ranges', 'atshift-ip-blocker' ); ?></a> <a href="https://stat.ripe.net/" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Network operator lookup (RIPEstat)', 'atshift-ip-blocker' ); ?></a></p>
		<?php // phpcs:enable PluginCheck.CodeAnalysis.Offloading.OffloadedContent ?>
		<p class="ipbw-meta"><?php esc_html_e( 'These links open external reference sites without including the selected IPs. Any IP you enter there is sent directly to that service.', 'atshift-ip-blocker' ); ?></p></section>
		<section class="ipbw-safety-step" aria-labelledby="ipbw-backup-title"><h4 id="ipbw-backup-title"><?php esc_html_e( '2. Download a recovery backup', 'atshift-ip-blocker' ); ?> <span class="ipbw-required"><?php esc_html_e( 'Required', 'atshift-ip-blocker' ); ?></span></h4>
		<p class="ipbw-meta"><?php esc_html_e( 'A backup in Recovery history is stored in the WordPress database and cannot be downloaded from this screen if WordPress becomes unreachable. Download the current .htaccess file to your computer before applying changes and confirm that it was saved.', 'atshift-ip-blocker' ); ?></p>
		<form class="ipbw-backup-download" method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>"><input type="hidden" name="action" value="ipbw_backup"><?php wp_nonce_field( 'ipbw_backup' ); ?><?php self::button( __( 'Download current .htaccess backup', 'atshift-ip-blocker' ), 'download' ); ?></form>
		<p class="ipbw-meta"><?php esc_html_e( 'To recover without WordPress, open your hosting control panel or SFTP, rename the downloaded .txt backup to .htaccess, and replace the .htaccess file in the site\'s WordPress directory.', 'atshift-ip-blocker' ); ?></p></section>
		<section class="ipbw-safety-step" aria-labelledby="ipbw-apply-title"><h4 id="ipbw-apply-title"><?php esc_html_e( '3. Confirm and apply', 'atshift-ip-blocker' ); ?></h4>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>"><input type="hidden" name="action" value="ipbw_apply"><?php wp_nonce_field( 'ipbw_apply' ); ?>
		<label class="ipbw-check"><input type="checkbox" name="address_confirmed" value="1" required><span><span class="ipbw-required"><?php esc_html_e( 'Required', 'atshift-ip-blocker' ); ?></span> <?php esc_html_e( 'I verified that these are client IPs, not CDN/proxy or shared-service addresses.', 'atshift-ip-blocker' ); ?></span></label>
		<label class="ipbw-check"><input type="checkbox" name="recovery_confirmed" value="1" required><span><span class="ipbw-required"><?php esc_html_e( 'Required', 'atshift-ip-blocker' ); ?></span> <?php esc_html_e( 'I can recover if WordPress becomes unreachable by replacing .htaccess with the backup file through my hosting control panel or SFTP.', 'atshift-ip-blocker' ); ?></span></label>
		<?php self::button( __( 'Apply server changes', 'atshift-ip-blocker' ), 'lock' ); ?></form></section></div><?php
	}

	private static function connections( $settings ) {
		?><section class="ipbw-section"><h2><?php esc_html_e( 'Connections & safety', 'atshift-ip-blocker' ); ?></h2><form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>"><input type="hidden" name="action" value="ipbw_save"><?php wp_nonce_field( 'ipbw_save' ); ?>
		<?php $sd_guidance = self::external_waf_guidance( $settings ); if ( '' !== $sd_guidance ) : ?>
		<p class="ipbw-message"><?php echo esc_html( $sd_guidance ); ?> <a href="<?php echo esc_url( admin_url( 'admin.php?page=atshift-semantic-deterrence-settings' ) ); ?>"><?php esc_html_e( 'Open Semantic Deterrence settings', 'atshift-ip-blocker' ); ?></a></p>
		<?php endif; ?>
		<fieldset><legend><?php esc_html_e( 'Read existing security logs', 'atshift-ip-blocker' ); ?></legend><?php foreach ( IP_Blocker_WAF_Sources::providers() as $key => $name ) : ?><?php $plugin_page = 0 === strpos( $key, 'cloudsecure' ) ? 'https://wordpress.org/plugins/cloudsecure-wp-security/' : 'https://wordpress.org/plugins/wordfence/'; ?><div class="ipbw-check ipbw-source"><label><input type="checkbox" name="sources[<?php echo esc_attr( $key ); ?>]" value="1" <?php checked( in_array( $key, $settings['sources'], true ) ); ?>> <?php echo esc_html( $name ); ?></label> <a href="<?php echo esc_url( $plugin_page ); ?>" target="_blank" rel="noopener noreferrer">WordPress.org <span class="dashicons dashicons-external" aria-hidden="true"></span></a></div><?php endforeach; ?></fieldset>
		<p class="ipbw-meta"><?php esc_html_e( 'WAF, login history and lockout requests are separate sources. Enable each source you want to read; their counts are never combined.', 'atshift-ip-blocker' ); ?></p>
		<p class="ipbw-meta"><?php esc_html_e( 'Raw IPs are read locally only when an administrator views the records. Provider logs are never modified. URLs, payloads, cookies and user accounts are not read.', 'atshift-ip-blocker' ); ?></p>
		<div class="ipbw-toolbar"><label><?php esc_html_e( 'Minimum repeat count', 'atshift-ip-blocker' ); ?> <select name="threshold"><?php foreach ( array( 20, 30, 50, 100 ) as $count ) : ?><option value="<?php echo esc_attr( $count ); ?>" <?php selected( $settings['threshold'], $count ); ?>><?php echo esc_html( $count ); ?></option><?php endforeach; ?></select></label><label><?php esc_html_e( 'Window (minutes)', 'atshift-ip-blocker' ); ?> <select name="minutes"><?php foreach ( array( 5, 10, 30 ) as $minutes ) : ?><option value="<?php echo esc_attr( $minutes ); ?>" <?php selected( $settings['minutes'], $minutes ); ?>><?php echo esc_html( $minutes ); ?></option><?php endforeach; ?></select></label></div>
		<label class="ipbw-label" for="ipbw-protected"><?php esc_html_e( 'Protected IP addresses', 'atshift-ip-blocker' ); ?></label><textarea id="ipbw-protected" name="protected" rows="4" spellcheck="false"><?php echo esc_textarea( $settings['protected'] ); ?></textarea>
		<p class="ipbw-meta"><?php esc_html_e( 'Your current REMOTE_ADDR and SERVER_ADDR are protected automatically. Forwarded IP headers are not trusted by this plugin. Add monitoring, proxy and administrator IPs here.', 'atshift-ip-blocker' ); ?></p>
		<label class="ipbw-check"><input type="checkbox" name="editing" value="1" <?php checked( $settings['editing'] ); ?>> <?php esc_html_e( 'Enable manual .htaccess editing with backup and self-check', 'atshift-ip-blocker' ); ?></label>
		<p class="ipbw-message is-warning"><?php esc_html_e( 'Apache 2.4 and same-directory, single-site WordPress only. Self-checks cannot guarantee recovery after process termination or hosting failures. Keep independent hosting/SFTP access. No background or automatic IP blocking.', 'atshift-ip-blocker' ); ?></p>
		<p class="ipbw-meta"><?php esc_html_e( 'Up to three full configuration backups and configured IPs remain in the local database. Preview and probe tokens expire. There is no Hub, telemetry, geolocation lookup or remote block list. Uninstall does not remove server blocks or recovery data.', 'atshift-ip-blocker' ); ?></p>
		<?php self::button( __( 'Save settings', 'atshift-ip-blocker' ), 'saved' ); ?></form></section><?php
	}
}
