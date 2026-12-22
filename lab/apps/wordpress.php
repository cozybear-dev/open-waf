<?php
// All visitors reach WordPress through openwaf's address, and its own limit on
// comments per address would stop them.
add_filter('comment_flood_filter', '__return_false');
add_filter('pre_comment_approved', fn($approved) => $approved === 'spam' ? $approved : 1);
add_filter('wp_mail', '__return_false');
add_filter('pre_wp_mail', '__return_true');
