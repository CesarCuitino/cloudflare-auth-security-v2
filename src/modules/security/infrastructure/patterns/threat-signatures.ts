/**
 * 🛡️ SECURITY MODULE - THREAT SIGNATURES
 * Patrones de amenazas migrados desde security.patterns.complete.ts
 */

import type { AttackCategory } from '../../domain/types';

export interface ThreatSignature {
  id: string;
  pattern: RegExp;
  category: AttackCategory;
  severity: number;
  timeout?: number;
  description: string;
  isActive: boolean;
  lastUpdated: Date;
}

export class ThreatSignatures {
  
  /**
   * PATRONES SQL INJECTION (22 patrones completos - MIGRACIÓN COMPLETA)
   */
  static getSQLInjectionPatterns(): ThreatSignature[] {
    return [
      // Union-based injection
      { 
        id: 'sql_union_select', 
        pattern: /union\s+(all\s+)?select/i, 
        category: 'SQL_INJECTION', 
        severity: 30, 
        timeout: 50, 
        description: 'Union-based SQL injection',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'sql_info_schema', 
        pattern: /select\s+.*\s+from\s+information_schema/i, 
        category: 'SQL_INJECTION', 
        severity: 25, 
        timeout: 60, 
        description: 'Information schema access',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'sql_mysql_schema', 
        pattern: /select\s+.*\s+from\s+mysql\./i, 
        category: 'SQL_INJECTION', 
        severity: 25, 
        timeout: 60, 
        description: 'MySQL system database access',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'sql_postgres_schema', 
        pattern: /select\s+.*\s+from\s+pg_/i, 
        category: 'SQL_INJECTION', 
        severity: 25, 
        timeout: 60, 
        description: 'PostgreSQL system catalog access',
        isActive: true,
        lastUpdated: new Date()
      },

      // Boolean-based blind
      { 
        id: 'sql_and_1_1', 
        pattern: /\s+and\s+1=1/i, 
        category: 'SQL_INJECTION', 
        severity: 15, 
        timeout: 30, 
        description: 'Boolean-based blind SQL injection (true)',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'sql_and_1_2', 
        pattern: /\s+and\s+1=2/i, 
        category: 'SQL_INJECTION', 
        severity: 15, 
        timeout: 30, 
        description: 'Boolean-based blind SQL injection (false)',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'sql_or_1_1', 
        pattern: /\s+or\s+1=1/i, 
        category: 'SQL_INJECTION', 
        severity: 15, 
        timeout: 30, 
        description: 'Boolean-based blind with OR (true)',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'sql_or_1_2', 
        pattern: /\s+or\s+1=2/i, 
        category: 'SQL_INJECTION', 
        severity: 15, 
        timeout: 30, 
        description: 'Boolean-based blind with OR (false)',
        isActive: true,
        lastUpdated: new Date()
      },

      // Time-based blind
      { 
        id: 'sql_waitfor_delay', 
        pattern: /waitfor\s+delay/i, 
        category: 'SQL_INJECTION', 
        severity: 25, 
        timeout: 40, 
        description: 'SQL Server time-based blind injection',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'sql_sleep', 
        pattern: /sleep\s*\(/i, 
        category: 'SQL_INJECTION', 
        severity: 25, 
        timeout: 40, 
        description: 'MySQL sleep function',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'sql_benchmark', 
        pattern: /benchmark\s*\(/i, 
        category: 'SQL_INJECTION', 
        severity: 25, 
        timeout: 40, 
        description: 'MySQL benchmark function',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'sql_pg_sleep', 
        pattern: /pg_sleep\s*\(/i, 
        category: 'SQL_INJECTION', 
        severity: 25, 
        timeout: 40, 
        description: 'PostgreSQL sleep function',
        isActive: true,
        lastUpdated: new Date()
      },

      // Stacked queries
      { 
        id: 'sql_stacked_queries', 
        pattern: /;\s*(insert|update|delete|drop|create|alter)/i, 
        category: 'SQL_INJECTION', 
        severity: 20, 
        timeout: 50, 
        description: 'Stacked queries',
        isActive: true,
        lastUpdated: new Date()
      },

      // Comment-based
      { 
        id: 'sql_comment_double_dash', 
        pattern: /--\s*$/, 
        category: 'SQL_INJECTION', 
        severity: 10, 
        timeout: 20, 
        description: 'SQL comment with double dash',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'sql_comment_block', 
        pattern: /\/\*.*\*\//, 
        category: 'SQL_INJECTION', 
        severity: 10, 
        timeout: 30, 
        description: 'SQL block comment',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'sql_comment_hash', 
        pattern: /#.*$/, 
        category: 'SQL_INJECTION', 
        severity: 10, 
        timeout: 20, 
        description: 'MySQL hash comment',
        isActive: true,
        lastUpdated: new Date()
      },

      // Error-based
      { 
        id: 'sql_extractvalue', 
        pattern: /extractvalue\s*\(/i, 
        category: 'SQL_INJECTION', 
        severity: 20, 
        timeout: 40, 
        description: 'MySQL ExtractValue error-based injection',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'sql_updatexml', 
        pattern: /updatexml\s*\(/i, 
        category: 'SQL_INJECTION', 
        severity: 20, 
        timeout: 40, 
        description: 'MySQL UpdateXML error-based injection',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'sql_exp', 
        pattern: /exp\s*\(/i, 
        category: 'SQL_INJECTION', 
        severity: 20, 
        timeout: 30, 
        description: 'MySQL EXP function',
        isActive: true,
        lastUpdated: new Date()
      },

      // Advanced techniques
      { 
        id: 'sql_load_file', 
        pattern: /load_file\s*\(/i, 
        category: 'SQL_INJECTION', 
        severity: 30, 
        timeout: 40, 
        description: 'MySQL LOAD_FILE function',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'sql_into_outfile', 
        pattern: /into\s+outfile/i, 
        category: 'SQL_INJECTION', 
        severity: 30, 
        timeout: 40, 
        description: 'MySQL INTO OUTFILE',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'sql_exec', 
        pattern: /exec\s*\(/i, 
        category: 'SQL_INJECTION', 
        severity: 25, 
        timeout: 40, 
        description: 'SQL Server EXEC function',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'sql_sp_executesql', 
        pattern: /sp_executesql/i, 
        category: 'SQL_INJECTION', 
        severity: 25, 
        timeout: 40, 
        description: 'SQL Server sp_executesql',
        isActive: true,
        lastUpdated: new Date()
      }
    ];
  }

  /**
   * PATRONES XSS (25 patrones completos - MIGRACIÓN COMPLETA)
   */
  static getXSSPatterns(): ThreatSignature[] {
    return [
      // Script tags
      { 
        id: 'xss_script_open', 
        pattern: /<script[^>]*>/i, 
        category: 'XSS', 
        severity: 25, 
        timeout: 80, 
        description: 'Script tag opening',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'xss_script_close', 
        pattern: /<\/script>/i, 
        category: 'XSS', 
        severity: 25, 
        timeout: 30, 
        description: 'Script tag closing',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'xss_script_full', 
        pattern: /<script[^>]*>.*<\/script>/i, 
        category: 'XSS', 
        severity: 25, 
        timeout: 100, 
        description: 'Complete script block',
        isActive: true,
        lastUpdated: new Date()
      },

      // Event handlers
      { 
        id: 'xss_onload', 
        pattern: /onload\s*=/i, 
        category: 'XSS', 
        severity: 20, 
        timeout: 30, 
        description: 'onload event handler',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'xss_onerror', 
        pattern: /onerror\s*=/i, 
        category: 'XSS', 
        severity: 20, 
        timeout: 30, 
        description: 'onerror event handler',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'xss_onclick', 
        pattern: /onclick\s*=/i, 
        category: 'XSS', 
        severity: 20, 
        timeout: 30, 
        description: 'onclick event handler',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'xss_onmouseover', 
        pattern: /onmouseover\s*=/i, 
        category: 'XSS', 
        severity: 20, 
        timeout: 30, 
        description: 'onmouseover event handler',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'xss_onfocus', 
        pattern: /onfocus\s*=/i, 
        category: 'XSS', 
        severity: 20, 
        timeout: 30, 
        description: 'onfocus event handler',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'xss_onblur', 
        pattern: /onblur\s*=/i, 
        category: 'XSS', 
        severity: 20, 
        timeout: 30, 
        description: 'onblur event handler',
        isActive: true,
        lastUpdated: new Date()
      },

      // JavaScript protocols
      { 
        id: 'xss_javascript_protocol', 
        pattern: /javascript\s*:/i, 
        category: 'XSS', 
        severity: 20, 
        timeout: 30, 
        description: 'JavaScript protocol',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'xss_vbscript_protocol', 
        pattern: /vbscript\s*:/i, 
        category: 'XSS', 
        severity: 20, 
        timeout: 30, 
        description: 'VBScript protocol',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'xss_data_html', 
        pattern: /data\s*:\s*text\/html/i, 
        category: 'XSS', 
        severity: 20, 
        timeout: 40, 
        description: 'Data URI with HTML',
        isActive: true,
        lastUpdated: new Date()
      },

      // HTML injection
      { 
        id: 'xss_iframe', 
        pattern: /<iframe[^>]*>/i, 
        category: 'XSS', 
        severity: 15, 
        timeout: 50, 
        description: 'Iframe tag injection',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'xss_embed', 
        pattern: /<embed[^>]*>/i, 
        category: 'XSS', 
        severity: 15, 
        timeout: 50, 
        description: 'Embed tag injection',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'xss_object', 
        pattern: /<object[^>]*>/i, 
        category: 'XSS', 
        severity: 15, 
        timeout: 50, 
        description: 'Object tag injection',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'xss_applet', 
        pattern: /<applet[^>]*>/i, 
        category: 'XSS', 
        severity: 15, 
        timeout: 50, 
        description: 'Applet tag injection',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'xss_form', 
        pattern: /<form[^>]*>/i, 
        category: 'XSS', 
        severity: 15, 
        timeout: 50, 
        description: 'Form tag injection',
        isActive: true,
        lastUpdated: new Date()
      },

      // Advanced XSS
      { 
        id: 'xss_eval', 
        pattern: /eval\s*\(/i, 
        category: 'XSS', 
        severity: 25, 
        timeout: 30, 
        description: 'JavaScript eval function',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'xss_settimeout', 
        pattern: /setTimeout\s*\(/i, 
        category: 'XSS', 
        severity: 20, 
        timeout: 40, 
        description: 'setTimeout function',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'xss_setinterval', 
        pattern: /setInterval\s*\(/i, 
        category: 'XSS', 
        severity: 20, 
        timeout: 40, 
        description: 'setInterval function',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'xss_document_write', 
        pattern: /document\.write/i, 
        category: 'XSS', 
        severity: 20, 
        timeout: 30, 
        description: 'document.write method',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'xss_create_element', 
        pattern: /document\.createElement/i, 
        category: 'XSS', 
        severity: 15, 
        timeout: 40, 
        description: 'document.createElement method',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'xss_innerhtml', 
        pattern: /innerHTML\s*=/i, 
        category: 'XSS', 
        severity: 15, 
        timeout: 30, 
        description: 'innerHTML property',
        isActive: true,
        lastUpdated: new Date()
      },

      // Encoded XSS
      { 
        id: 'xss_hex_encoded', 
        pattern: /&#x/i, 
        category: 'XSS', 
        severity: 20, 
        timeout: 20, 
        description: 'Hexadecimal HTML entity',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'xss_url_encoded_script', 
        pattern: /%3C%73%63%72%69%70%74/i, 
        category: 'XSS', 
        severity: 25, 
        timeout: 30, 
        description: 'URL-encoded script tag',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'xss_html_encoded_script', 
        pattern: /&lt;script/i, 
        category: 'XSS', 
        severity: 20, 
        timeout: 30, 
        description: 'HTML-encoded script tag',
        isActive: true,
        lastUpdated: new Date()
      }
    ];
  }

  /**
   * PATRONES COMMAND INJECTION (18 patrones completos - MIGRACIÓN COMPLETA)
   */
  static getCommandInjectionPatterns(): ThreatSignature[] {
    return [
      // Basic commands
      { 
        id: 'cmd_semicolon_commands', 
        pattern: /;\s*(ls|dir|cat|type|ping|curl|wget|whoami|id|ps|netstat)/i, 
        category: 'COMMAND_INJECTION', 
        severity: 25, 
        timeout: 60, 
        description: 'Command injection with semicolon',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'cmd_pipe_commands', 
        pattern: /\|\s*(ls|dir|cat|type|ping|curl|wget|whoami|id|ps|netstat)/i, 
        category: 'COMMAND_INJECTION', 
        severity: 25, 
        timeout: 60, 
        description: 'Command injection with pipe',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'cmd_and_commands', 
        pattern: /&&\s*(ls|dir|cat|type|ping|curl|wget|whoami|id|ps|netstat)/i, 
        category: 'COMMAND_INJECTION', 
        severity: 25, 
        timeout: 60, 
        description: 'Command injection with AND',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'cmd_or_commands', 
        pattern: /\|\|\s*(ls|dir|cat|type|ping|curl|wget|whoami|id|ps|netstat)/i, 
        category: 'COMMAND_INJECTION', 
        severity: 25, 
        timeout: 60, 
        description: 'Command injection with OR',
        isActive: true,
        lastUpdated: new Date()
      },

      // Command substitution
      { 
        id: 'cmd_backticks', 
        pattern: /`.*`/, 
        category: 'COMMAND_INJECTION', 
        severity: 30, 
        timeout: 50, 
        description: 'Command substitution with backticks',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'cmd_dollar_substitution', 
        pattern: /\$\(.*\)/, 
        category: 'COMMAND_INJECTION', 
        severity: 30, 
        timeout: 50, 
        description: 'Command substitution with $()',
        isActive: true,
        lastUpdated: new Date()
      },

      // PowerShell
      { 
        id: 'cmd_powershell', 
        pattern: /powershell\s/i, 
        category: 'COMMAND_INJECTION', 
        severity: 30, 
        timeout: 40, 
        description: 'PowerShell execution',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'cmd_cmd_c', 
        pattern: /cmd\s*\/c/i, 
        category: 'COMMAND_INJECTION', 
        severity: 30, 
        timeout: 30, 
        description: 'Windows cmd.exe execution',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'cmd_exe', 
        pattern: /cmd\.exe/i, 
        category: 'COMMAND_INJECTION', 
        severity: 30, 
        timeout: 30, 
        description: 'Direct cmd.exe reference',
        isActive: true,
        lastUpdated: new Date()
      },

      // Unix shells
      { 
        id: 'cmd_bash', 
        pattern: /\/bin\/bash/i, 
        category: 'COMMAND_INJECTION', 
        severity: 30, 
        timeout: 30, 
        description: 'Bash shell execution',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'cmd_sh', 
        pattern: /\/bin\/sh/i, 
        category: 'COMMAND_INJECTION', 
        severity: 30, 
        timeout: 30, 
        description: 'Shell execution',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'cmd_zsh', 
        pattern: /\/bin\/zsh/i, 
        category: 'COMMAND_INJECTION', 
        severity: 30, 
        timeout: 30, 
        description: 'ZSH shell execution',
        isActive: true,
        lastUpdated: new Date()
      },

      // Advanced techniques
      { 
        id: 'cmd_chmod', 
        pattern: /chmod\s/i, 
        category: 'COMMAND_INJECTION', 
        severity: 25, 
        timeout: 30, 
        description: 'File permission modification',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'cmd_chown', 
        pattern: /chown\s/i, 
        category: 'COMMAND_INJECTION', 
        severity: 25, 
        timeout: 30, 
        description: 'File ownership modification',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'cmd_sudo', 
        pattern: /sudo\s/i, 
        category: 'COMMAND_INJECTION', 
        severity: 25, 
        timeout: 30, 
        description: 'Privilege escalation with sudo',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'cmd_su', 
        pattern: /su\s/i, 
        category: 'COMMAND_INJECTION', 
        severity: 25, 
        timeout: 30, 
        description: 'User switching command',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'cmd_nc', 
        pattern: /nc\s/i, 
        category: 'COMMAND_INJECTION', 
        severity: 20, 
        timeout: 30, 
        description: 'Netcat network utility',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'cmd_ssh', 
        pattern: /ssh\s/i, 
        category: 'COMMAND_INJECTION', 
        severity: 20, 
        timeout: 30, 
        description: 'SSH protocol usage',
        isActive: true,
        lastUpdated: new Date()
      }
    ];
  }

  /**
   * PATRONES PATH TRAVERSAL (15 patrones completos - MIGRACIÓN COMPLETA)
   */
  static getPathTraversalPatterns(): ThreatSignature[] {
    return [
      // Basic traversal
      { 
        id: 'path_dot_dot_slash', 
        pattern: /\.\.\//g, 
        category: 'PATH_TRAVERSAL', 
        severity: 15, 
        timeout: 30, 
        description: 'Basic directory traversal with ../',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'path_dot_dot_backslash', 
        pattern: /\.\.\\/g, 
        category: 'PATH_TRAVERSAL', 
        severity: 15, 
        timeout: 30, 
        description: 'Basic directory traversal with ..\\ ',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'path_url_encoded_slash', 
        pattern: /\.\.%2f/gi, 
        category: 'PATH_TRAVERSAL', 
        severity: 20, 
        timeout: 30, 
        description: 'URL-encoded directory traversal',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'path_url_encoded_backslash', 
        pattern: /\.\.%5c/gi, 
        category: 'PATH_TRAVERSAL', 
        severity: 20, 
        timeout: 30, 
        description: 'URL-encoded backslash traversal',
        isActive: true,
        lastUpdated: new Date()
      },

      // Double URL encoded
      { 
        id: 'path_double_url_encoded_slash', 
        pattern: /%2e%2e%2f/gi, 
        category: 'PATH_TRAVERSAL', 
        severity: 20, 
        timeout: 40, 
        description: 'Double URL-encoded traversal',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'path_double_url_encoded_backslash', 
        pattern: /%2e%2e%5c/gi, 
        category: 'PATH_TRAVERSAL', 
        severity: 20, 
        timeout: 40, 
        description: 'Double URL-encoded backslash',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'path_triple_url_encoded', 
        pattern: /%252e%252e%252f/gi, 
        category: 'PATH_TRAVERSAL', 
        severity: 25, 
        timeout: 40, 
        description: 'Triple URL-encoded traversal',
        isActive: true,
        lastUpdated: new Date()
      },

      // Unicode encoded
      { 
        id: 'path_unicode_encoded_slash', 
        pattern: /\u002e\u002e\u002f/gi, 
        category: 'PATH_TRAVERSAL', 
        severity: 20, 
        timeout: 40, 
        description: 'Unicode-encoded traversal',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'path_unicode_encoded_backslash', 
        pattern: /\u002e\u002e\u005c/gi, 
        category: 'PATH_TRAVERSAL', 
        severity: 20, 
        timeout: 40, 
        description: 'Unicode-encoded backslash',
        isActive: true,
        lastUpdated: new Date()
      },

      // Unix system files
      { 
        id: 'path_etc_passwd', 
        pattern: /\/etc\/passwd/i, 
        category: 'PATH_TRAVERSAL', 
        severity: 30, 
        timeout: 30, 
        description: 'Linux password file access',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'path_etc_shadow', 
        pattern: /\/etc\/shadow/i, 
        category: 'PATH_TRAVERSAL', 
        severity: 30, 
        timeout: 30, 
        description: 'Linux shadow file access',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'path_proc_environ', 
        pattern: /\/proc\/self\/environ/i, 
        category: 'PATH_TRAVERSAL', 
        severity: 30, 
        timeout: 40, 
        description: 'Process environment variables',
        isActive: true,
        lastUpdated: new Date()
      },

      // Windows system files
      { 
        id: 'path_boot_ini', 
        pattern: /boot\.ini/i, 
        category: 'PATH_TRAVERSAL', 
        severity: 30, 
        timeout: 30, 
        description: 'Windows boot.ini file',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'path_win_ini', 
        pattern: /win\.ini/i, 
        category: 'PATH_TRAVERSAL', 
        severity: 30, 
        timeout: 30, 
        description: 'Windows win.ini file',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'path_system32', 
        pattern: /system32/i, 
        category: 'PATH_TRAVERSAL', 
        severity: 25, 
        timeout: 30, 
        description: 'Windows System32 directory',
        isActive: true,
        lastUpdated: new Date()
      }
    ];
  }

  /**
   * PATRONES LDAP INJECTION (5 patrones completos - MIGRACIÓN COMPLETA)
   */
  static getLDAPInjectionPatterns(): ThreatSignature[] {
    return [
      { 
        id: 'ldap_or_injection', 
        pattern: /\(\|\(/i, 
        category: 'LDAP_INJECTION', 
        severity: 20, 
        timeout: 30, 
        description: 'LDAP OR injection',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'ldap_and_injection', 
        pattern: /\)&\(/i, 
        category: 'LDAP_INJECTION', 
        severity: 20, 
        timeout: 30, 
        description: 'LDAP AND injection',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'ldap_wildcard_injection', 
        pattern: /\*\)\(/i, 
        category: 'LDAP_INJECTION', 
        severity: 20, 
        timeout: 30, 
        description: 'LDAP wildcard injection',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'ldap_or_wildcard', 
        pattern: /\|\(.*=\*\)/i, 
        category: 'LDAP_INJECTION', 
        severity: 20, 
        timeout: 40, 
        description: 'LDAP OR with wildcard',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'ldap_and_wildcard', 
        pattern: /&\(.*=\*\)/i, 
        category: 'LDAP_INJECTION', 
        severity: 20, 
        timeout: 40, 
        description: 'LDAP AND with wildcard',
        isActive: true,
        lastUpdated: new Date()
      }
    ];
  }

  /**
   * PATRONES NOSQL INJECTION (9 patrones completos - MIGRACIÓN COMPLETA)
   */
  static getNoSQLInjectionPatterns(): ThreatSignature[] {
    return [
      { 
        id: 'nosql_not_equal', 
        pattern: /\$ne\s*:/i, 
        category: 'NOSQL_INJECTION', 
        severity: 15, 
        timeout: 30, 
        description: 'MongoDB $ne operator',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'nosql_greater_than', 
        pattern: /\$gt\s*:/i, 
        category: 'NOSQL_INJECTION', 
        severity: 15, 
        timeout: 30, 
        description: 'MongoDB $gt operator',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'nosql_less_than', 
        pattern: /\$lt\s*:/i, 
        category: 'NOSQL_INJECTION', 
        severity: 15, 
        timeout: 30, 
        description: 'MongoDB $lt operator',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'nosql_regex', 
        pattern: /\$regex\s*:/i, 
        category: 'NOSQL_INJECTION', 
        severity: 20, 
        timeout: 40, 
        description: 'MongoDB $regex operator',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'nosql_where', 
        pattern: /\$where\s*:/i, 
        category: 'NOSQL_INJECTION', 
        severity: 25, 
        timeout: 40, 
        description: 'MongoDB $where operator',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'nosql_or', 
        pattern: /\$or\s*:/i, 
        category: 'NOSQL_INJECTION', 
        severity: 20, 
        timeout: 30, 
        description: 'MongoDB $or operator',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'nosql_and', 
        pattern: /\$and\s*:/i, 
        category: 'NOSQL_INJECTION', 
        severity: 15, 
        timeout: 30, 
        description: 'MongoDB $and operator',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'nosql_exists', 
        pattern: /\$exists\s*:/i, 
        category: 'NOSQL_INJECTION', 
        severity: 15, 
        timeout: 30, 
        description: 'MongoDB $exists operator',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'nosql_this_property', 
        pattern: /this\.\w+={2,}\w+/i, 
        category: 'NOSQL_INJECTION', 
        severity: 20, 
        timeout: 40, 
        description: 'JavaScript property injection',
        isActive: true,
        lastUpdated: new Date()
      }
    ];
  }

  /**
   * PATRONES GRAPHQL ABUSE (4 patrones completos - MIGRACIÓN COMPLETA)
   */
  static getGraphQLPatterns(): ThreatSignature[] {
    return [
      { 
        id: 'graphql_schema', 
        pattern: /\{\s*__schema/i, 
        category: 'GRAPHQL_ABUSE', 
        severity: 25, 
        timeout: 40, 
        description: 'GraphQL schema introspection',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'graphql_type', 
        pattern: /\{\s*__type/i, 
        category: 'GRAPHQL_ABUSE', 
        severity: 25, 
        timeout: 40, 
        description: 'GraphQL type introspection',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'graphql_introspection_query', 
        pattern: /introspectionQuery/i, 
        category: 'GRAPHQL_ABUSE', 
        severity: 25, 
        timeout: 30, 
        description: 'GraphQL introspection query',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'graphql_query_introspection', 
        pattern: /query\s+IntrospectionQuery/i, 
        category: 'GRAPHQL_ABUSE', 
        severity: 25, 
        timeout: 40, 
        description: 'Named introspection query',
        isActive: true,
        lastUpdated: new Date()
      }
    ];
  }

  /**
   * PATRONES BYPASS ATTEMPT (13 patrones completos - MIGRACIÓN COMPLETA)
   */
  static getBypassPatterns(): ThreatSignature[] {
    return [
      // Space alternatives
      { 
        id: 'bypass_comment_space', 
        pattern: /\/\*\*\//, 
        category: 'BYPASS_ATTEMPT', 
        severity: 15, 
        timeout: 20, 
        description: 'Comment-based space bypass',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'bypass_plus_space', 
        pattern: /\+/, 
        category: 'BYPASS_ATTEMPT', 
        severity: 10, 
        timeout: 15, 
        description: 'Plus sign space bypass',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'bypass_url_encoded_space', 
        pattern: /%20/, 
        category: 'BYPASS_ATTEMPT', 
        severity: 10, 
        timeout: 15, 
        description: 'URL-encoded space',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'bypass_tab_encoded', 
        pattern: /%09/, 
        category: 'BYPASS_ATTEMPT', 
        severity: 10, 
        timeout: 15, 
        description: 'URL-encoded tab',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'bypass_newline_encoded', 
        pattern: /%0a/, 
        category: 'BYPASS_ATTEMPT', 
        severity: 10, 
        timeout: 15, 
        description: 'URL-encoded newline',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'bypass_carriage_return', 
        pattern: /%0d/, 
        category: 'BYPASS_ATTEMPT', 
        severity: 10, 
        timeout: 15, 
        description: 'URL-encoded carriage return',
        isActive: true,
        lastUpdated: new Date()
      },

      // Case variations
      { 
        id: 'bypass_case_select', 
        pattern: /SeLeCt/i, 
        category: 'BYPASS_ATTEMPT', 
        severity: 15, 
        timeout: 20, 
        description: 'Case variation of SELECT',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'bypass_case_union', 
        pattern: /UnIoN/i, 
        category: 'BYPASS_ATTEMPT', 
        severity: 15, 
        timeout: 20, 
        description: 'Case variation of UNION',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'bypass_case_script', 
        pattern: /ScRiPt/i, 
        category: 'BYPASS_ATTEMPT', 
        severity: 15, 
        timeout: 20, 
        description: 'Case variation of SCRIPT',
        isActive: true,
        lastUpdated: new Date()
      },

      // Character encoding
      { 
        id: 'bypass_char_function', 
        pattern: /CHAR\(/i, 
        category: 'BYPASS_ATTEMPT', 
        severity: 20, 
        timeout: 30, 
        description: 'CHAR function for encoding',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'bypass_chr_function', 
        pattern: /CHR\(/i, 
        category: 'BYPASS_ATTEMPT', 
        severity: 20, 
        timeout: 30, 
        description: 'CHR function for encoding',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'bypass_ascii_function', 
        pattern: /ASCII\(/i, 
        category: 'BYPASS_ATTEMPT', 
        severity: 20, 
        timeout: 30, 
        description: 'ASCII function for encoding',
        isActive: true,
        lastUpdated: new Date()
      },
      { 
        id: 'bypass_hex_function', 
        pattern: /HEX\(/i, 
        category: 'BYPASS_ATTEMPT', 
        severity: 20, 
        timeout: 30, 
        description: 'HEX function for encoding',
        isActive: true,
        lastUpdated: new Date()
      }
    ];
  }

  /**
   * USER AGENTS SOSPECHOSOS (50+ herramientas - MIGRACIÓN COMPLETA)
   */
  static getSuspiciousUserAgents(): string[] {
    return [
      // SQL Injection tools
      'sqlmap', 'havij', 'pangolin', 'jsql', 'sqlninja', 'sqlsus', 'bsqlbf',
      
      // Web scanners
      'nikto', 'openvas', 'nessus', 'qualys', 'rapid7', 'nexpose', 'retina', 'wikto', 'paros', 'websecurify',
      
      // Burp Suite & ZAP
      'burp', 'burpsuite', 'zap', 'zaproxy', 'owasp',
      
      // Network scanners
      'nmap', 'masscan', 'zmap', 'angry', 'unicornscan',
      
      // Directory busters
      'dirb', 'dirbuster', 'gobuster', 'feroxbuster', 'ffuf', 'wfuzz', 'dirsearch',
      
      // Brute forcers
      'hydra', 'medusa', 'patator', 'brutex', 'thc-hydra', 'ncrack',
      
      // Crawlers maliciosos
      'httrack', 'wget', 'curl', 'python-requests', 'urllib', 'mechanize', 'scrapy', 'beautiful',
      
      // Exploit frameworks
      'metasploit', 'msfconsole', 'empire', 'cobalt', 'beef', 'armitage',
      
      // Bot patterns
      'bot', 'crawler', 'spider', 'scraper', 'scanner', 'exploit', 'hack', 'pentest'
    ];
  }

  /**
   * ENDPOINTS SENSIBLES (22+ patrones - MIGRACIÓN COMPLETA)
   */
  static getSensitiveEndpoints(): RegExp[] {
    return [
      // Admin panels
      /\/admin/i, /\/administrator/i, /\/wp-admin/i, /\/phpmyadmin/i, /\/cpanel/i, /\/plesk/i, /\/webmin/i,
      
      // Config files
      /\/.env/i, /\/config/i, /\/wp-config/i, /\/database/i, /\/settings/i,
      
      // Backup files
      /\.bak$/i, /\.backup$/i, /\.old$/i, /\.zip$/i, /\.tar$/i, /\.sql$/i,
      
      // Development files
      /\.git/i, /\.svn/i, /debug/i, /test/i, /staging/i, /dev/i
    ];
  }

  /**
   * HEADERS SOSPECHOSOS (MIGRACIÓN COMPLETA)
   */
  static getSuspiciousHeaders(): Record<string, RegExp[]> {
    return {
      'x-forwarded-for': [
        /127\.0\.0\.1/, /localhost/, /10\.\d+\.\d+\.\d+/, /192\.168\.\d+\.\d+/, /172\.(1[6-9]|2[0-9]|3[0-1])\.\d+\.\d+/
      ],
      'user-agent': this.getSuspiciousUserAgents().map(ua => new RegExp(ua, 'i')),
      'referer': [/hack/i, /exploit/i, /pentest/i, /vulnerability/i, /scanner/i, /injection/i]
    };
  }

  /**
   * Obtiene todos los patrones activos organizados por categoría (MIGRACIÓN COMPLETA)
   */
  static getAllActivePatterns(): Record<AttackCategory, ThreatSignature[]> {
    return {
      SQL_INJECTION: this.getSQLInjectionPatterns(),
      XSS: this.getXSSPatterns(),
      COMMAND_INJECTION: this.getCommandInjectionPatterns(),
      PATH_TRAVERSAL: this.getPathTraversalPatterns(),
      LDAP_INJECTION: this.getLDAPInjectionPatterns(),
      NOSQL_INJECTION: this.getNoSQLInjectionPatterns(),
      GRAPHQL_ABUSE: this.getGraphQLPatterns(),
      BYPASS_ATTEMPT: this.getBypassPatterns(),
      USER_AGENT_ABUSE: [],
      HEADER_MANIPULATION: [],
      ENDPOINT_ABUSE: [],
    };
  }

  /**
   * Calcula el score de severidad para un patrón (MIGRACIÓN COMPLETA)
   */
  static getSeverityScore(category: AttackCategory, pattern: ThreatSignature): number {
    const baseSeverity = pattern.severity;
    
    // Aplicar multiplicadores específicos por categoría (lógica original)
    switch (category) {
      case 'SQL_INJECTION':
        // Union-based y time-based = más peligroso
        if (pattern.id.includes('union') || pattern.id.includes('sleep') || pattern.id.includes('waitfor')) {
          return baseSeverity * 1.2;
        }
        // Boolean-based = moderado
        if (pattern.id.includes('and_') || pattern.id.includes('or_')) {
          return baseSeverity * 1.0;
        }
        break;
        
      case 'XSS':
        // Script tags = muy peligroso
        if (pattern.id.includes('script')) {
          return baseSeverity * 1.1;
        }
        // Event handlers = peligroso
        if (pattern.id.includes('on')) {
          return baseSeverity * 1.05;
        }
        break;
        
      case 'COMMAND_INJECTION':
        // Shells = crítico
        if (pattern.id.includes('bash') || pattern.id.includes('cmd') || pattern.id.includes('powershell')) {
          return baseSeverity * 1.15;
        }
        break;
        
      case 'PATH_TRAVERSAL':
        // Archivos críticos del sistema = muy peligroso
        if (pattern.id.includes('passwd') || pattern.id.includes('shadow') || pattern.id.includes('boot')) {
          return baseSeverity * 1.2;
        }
        break;
        
      default:
        return baseSeverity;
    }
    
    return Math.min(100, Math.round(baseSeverity));
  }

  /**
   * PAÍSES SOSPECHOSOS (MIGRACIÓN COMPLETA)
   */
  static getSuspiciousCountries(): string[] {
    return ['TOR', 'VPN', 'PROXY', 'CN', 'RU', 'KP', 'IR'];
  }

  /**
   * Obtiene todos los patrones de una categoría específica
   */
  static getPatternsByCategory(category: AttackCategory): ThreatSignature[] {
    const allPatterns = this.getAllActivePatterns();
    return allPatterns[category] || [];
  }

  /**
   * Obtiene el conteo total de patrones por categoría
   */
  static getPatternCounts(): Record<AttackCategory, number> {
    const allPatterns = this.getAllActivePatterns();
    const counts: Record<AttackCategory, number> = {} as Record<AttackCategory, number>;
    
    for (const [category, patterns] of Object.entries(allPatterns)) {
      counts[category as AttackCategory] = patterns.length;
    }
    
    return counts;
  }

  /**
   * Obtiene el total de patrones migrados
   */
  static getTotalPatternCount(): number {
    const counts = this.getPatternCounts();
    return Object.values(counts).reduce((total, count) => total + count, 0);
  }
}
