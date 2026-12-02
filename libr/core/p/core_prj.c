/* radare - MIT - Copyright 2024-2026 - pancake */

// R2R db/cmd/newprj

#define R_LOG_ORIGIN "prj"

#include <r_core.h>
#include "newprj/newprj.h"
#include "newprj/format.inc.c"
#include "newprj/maps.inc.c"
#include "newprj/checkpoint.inc.c"
#include "newprj/save.inc.c"
#include "newprj/load.inc.c"

/* Data-only checkpoint for a caller-verified already-open program. No script,
 * config, IO, debug or embedded command records are restored. */
R_API RBuffer *r_core_analysis_checkpoint_capture(RCore *core) {
	R_RETURN_VAL_IF_FAIL (core && core->io && core->io->desc, NULL);
	return rprj_capture (core, true);
}

R_API bool r_core_analysis_checkpoint_restore(RCore *core, RBuffer *buffer) {
	R_RETURN_VAL_IF_FAIL (core && core->io && core->io->desc && buffer, false);
	/* Validate the chunk envelope and allowlist before mutating analysis. */
	R2ProjectHeader hdr;
	r_buf_seek (buffer, 0, SEEK_SET);
	if (!rprj_header_read (buffer, &hdr) || hdr.version != RPRJ_VERSION) {
		return false;
	}
	const ut64 size = r_buf_size (buffer);
	ut32 seen = 0;
	const ut32 required = (1U << RPRJ_MODS) | (1U << RPRJ_TYPE) | (1U << RPRJ_FLAG)
		| (1U << RPRJ_TLNK) | (1U << RPRJ_GLOB) | (1U << RPRJ_CMNT)
		| (1U << RPRJ_VART) | (1U << RPRJ_HINT) | (1U << RPRJ_FUNC)
		| (1U << RPRJ_XREF) | (1U << RPRJ_STRS) | (1U << RPRJ_CHECKPOINT_STATE);
	const ut32 allowed = required | (1U << RPRJ_DATA);
	while (r_buf_at (buffer) < size) {
		const ut64 at = r_buf_at (buffer);
		R2ProjectEntry entry;
		if (!rprj_entry_read (buffer, &entry) || entry.type >= 32
			|| !(allowed & (1U << entry.type)) || (seen & (1U << entry.type))
			|| entry.size < RPRJ_ENTRY_SIZE || entry.size > size - at) {
			return false;
		}
		seen |= 1U << entry.type;
		r_buf_seek (buffer, at + entry.size, SEEK_SET);
	}
	if ((seen & required) != required) {
		return false;
	}
	r_buf_seek (buffer, 0, SEEK_SET);
	char *result = rprj_load (core, buffer, R_CORE_NEWPRJ_MODE_LOAD | R_CORE_NEWPRJ_MODE_CHECKPOINT);
	const bool ok = result != NULL;
	free (result);
	return ok;
}

static RCoreHelpMessage help_msg_prj = {
	"Usage:", "prj [action] [file]", "Manage project files",
	"prj list", "", "list all projects",
	"prj save", " [file]", "save current state into a project file",
	"prj info", " [file]", "show information about the project file",
	"prj load", " [file]", "merge project information into the current session",
	"prj open", " [file]", "close current session and open the project from scratch",
	"prj diff", " [file]", "print commands for differences from file to current session",
	"prj r2", " [file]", "print an r2 script for parsing purposes",
	NULL
};

static RCmdResult prj_load(RCmdContext *ctx, const char *file, int mode) {
	char *out = r_core_newprj_load (ctx->user, file, mode);
	if (!out) {
		return (RCmdResult) { .status = 1 };
	}
	r_cons_print (ctx->cons, out);
	free (out);
	return (RCmdResult) { 0 };
}

static RCmdResult prj_save(RCmdContext *ctx, const char *file) {
	RCore *core = ctx->user;
	const bool exists = r_file_exists (file);
	if (exists && r_config_get_b (core->config, "scr.interactive")
			&& !r_cons_yesno (ctx->cons, 'y', "Overwrite project file (Y/n)")) {
		R_LOG_ERROR ("File exists");
		return (RCmdResult) { .status = 1 };
	}
	if (exists) {
		r_file_rm (file);
	}
	return (RCmdResult) { .status = r_core_newprj_save (core, file)? 0: 1 };
}

static RCmdResult prj_open(RCmdContext *ctx, const char *file) {
	RCore *core = ctx->user;
	if (!r_file_exists (file)) {
		R_LOG_ERROR ("Cannot find project file: %s", file);
		return (RCmdResult) { .status = 1 };
	}
	// nothing to discard when the session is the project file being opened
	RBinFile *bf = r_bin_cur (core->bin);
	RBinPlugin *plugin = r_bin_file_cur_plugin (bf);
	const bool reopen = plugin && !strcmp (plugin->meta.name, "prj") && bf->file && !strcmp (bf->file, file);
	if (!reopen && r_config_get_b (core->config, "scr.interactive")
			&& !r_cons_yesno (ctx->cons, 'n', "Opening a project discards the current session (files, flags, anal, config). Continue? (y/N)")) {
		R_LOG_INFO ("Aborted");
		return (RCmdResult) { .status = 1 };
	}
	return prj_load (ctx, file, R_CORE_NEWPRJ_MODE_LOAD | R_CORE_NEWPRJ_MODE_CMD | R_CORE_NEWPRJ_MODE_RIO);
}

static void prj_help(RCmdContext *ctx) {
	r_cons_cmd_help (ctx->cons, help_msg_prj);
}

static bool prj_action_help(RCmdContext *ctx, RStrs action) {
	const size_t len = r_strs_len (action);
	if (!len || action.b[-1] != '?') {
		return false;
	}
	char *cmd = r_str_newf ("prj %.*s", (int)(len - 1), action.a);
	int matches = cmd? r_cons_cmd_help_match (ctx->cons, help_msg_prj, cmd, 0, true): 0;
	free (cmd);
	return matches > 0;
}

static RCmdResult prj_invalid(RCmdContext *ctx) {
	prj_help (ctx);
	return (RCmdResult) { .status = 2 };
}

static RCmdResult prj_callback(RCmdContext *ctx) {
	const size_t argc = r_cmdctx_argc (ctx);
	RStrs *args = R_VEC_START_ITER (&ctx->args);
	const bool help = (!argc && (r_strs_empty (ctx->subcmd) || r_cmdctx_help (ctx)))
		|| (argc == 1 && r_strs_equals_str (args[0], "?"));
	if (help) {
		prj_help (ctx);
		return (RCmdResult) { 0 };
	}
	if (argc == 1 && prj_action_help (ctx, args[0])) {
		return (RCmdResult) { 0 };
	}
	if (argc == 1 && r_strs_equals_str (args[0], "list")) {
		return (RCmdResult) { .status = r_core_project_list (ctx->user, 0) };
	}
	if (argc != 2) {
		return prj_invalid (ctx);
	}
	const char *file = args[1].a;
	if (r_strs_equals_str (args[0], "save")) {
		return prj_save (ctx, file);
	}
	if (r_strs_equals_str (args[0], "load")) {
		return prj_load (ctx, file, R_CORE_NEWPRJ_MODE_LOAD | R_CORE_NEWPRJ_MODE_CMD);
	}
	if (r_strs_equals_str (args[0], "open")) {
		return prj_open (ctx, file);
	}
	if (r_strs_equals_str (args[0], "info")) {
		return prj_load (ctx, file, R_CORE_NEWPRJ_MODE_LOG);
	}
	if (r_strs_equals_str (args[0], "diff")) {
		return prj_load (ctx, file, R_CORE_NEWPRJ_MODE_DIFF);
	}
	if (r_strs_equals_str (args[0], "r2")) {
		return prj_load (ctx, file, R_CORE_NEWPRJ_MODE_SCRIPT);
	}
	return prj_invalid (ctx);
}

RCorePlugin r_core_plugin_prj = {
	.meta = {
		.name = "prj",
		.desc = "Experimental binary projects",
		.author = "pancake",
		.license = "MIT",
	},
	.command = "prj",
	.call_ctx = prj_callback,
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_CORE,
	.data = &r_core_plugin_prj,
	.version = R2_VERSION
};
#endif
