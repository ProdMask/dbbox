# WordPress MySQL database backup
# Created by UpdraftPlus version 1.24.1 (https://updraftplus.com)
# WordPress Version: 6.5, running on PHP 8.2.1 (Apache), MySQL 8.0.36
# Backup of: https://it's-a-site.example
# Site info: end

# Generated: Friday 27. December 2026 10:00 UTC
# Hostname: localhost
# Database: `wp`
# --------------------------------------------------------
/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;
/*!40101 SET NAMES utf8mb4 */;
/*!40101 SET foreign_key_checks = 0 */;

# --------------------------------------------------------
# Table: `wp_options`

# Delete any existing table `wp_options`
DROP TABLE IF EXISTS `wp_options`;

CREATE TABLE `wp_options` (`option_id` bigint unsigned NOT NULL AUTO_INCREMENT,`option_value` longtext NOT NULL,PRIMARY KEY (`option_id`)) ENGINE=InnoDB;

# Data contents of table `wp_options`
INSERT INTO `wp_options` VALUES (1, 'a:1:{s:3:\"a\\b\";s:2:\"\';\";}'),
 (2, 'x') ;
# End of data contents of table `wp_options`
/*!40101 SET CHARACTER_SET_CLIENT=@OLD_CHARACTER_SET_CLIENT */;
