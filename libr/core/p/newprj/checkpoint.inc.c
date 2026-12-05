// Extended native analysis state; legacy data-only checkpoints keep absolute addresses.
static void rprj_state_write_addr(RPrjCursor *cur, ut64 addr) {
	if (cur->relative_state) {
		rprj_write_project_addr (cur->b, rprj_mod_addr (cur, addr));
	} else {
		rprj_write_le64 (cur->b, addr);
	}
}

static void rprj_checkpoint_write(RPrjCursor *cur) {
	RBuffer *b = cur->b;
	RList *fcns = r_anal_get_fcns (cur->core->anal);
	RListIter *it;
	RAnalFunction *fcn;
	rprj_write_le32 (b, r_list_length (fcns));
	r_list_foreach (fcns, it, fcn) {
		rprj_state_write_addr (cur, fcn->addr);
		rprj_write_le32 (b, fcn->ninstr);
		rprj_write_le64 (b, fcn->stack);
		rprj_write_le64 (b, fcn->bp_off);
		rprj_write_le64 (b, fcn->reg_save_area);
		rprj_write_le32 (b, fcn->stack_pop);
		rprj_write_le32 (b, (fcn->bp_frame? 1: 0) | (fcn->bp_from_sp? 2: 0)
			| ((fcn->attrs & R_ANAL_FCN_ATTR_VARIADIC)? 4: 0) | ((fcn->attrs & R_ANAL_FCN_ATTR_PURE)? 8: 0));
		rprj_write_le32 (b, RVecAnalBlockPtr_length (&fcn->bbs));
		RAnalBlock **slot;
		R_VEC_FOREACH (&fcn->bbs, slot) {
			RAnalBlock *bb = *slot;
			if (bb->ninstr < 0 || bb->ninstr >= UT16_MAX / 2 || (ut64)bb->ninstr > bb->size
				|| (bb->ninstr > 1 && (!bb->op_pos || bb->op_pos_size < bb->ninstr - 1))) {
				cur->checkpoint_failed = true;
				return;
			}
			rprj_state_write_addr (cur, bb->addr);
			rprj_write_le32 (b, bb->ninstr);
			rprj_write_le32 (b, bb->stackptr);
			rprj_write_le32 (b, bb->parent_stackptr);
			rprj_write_le64 (b, bb->cmpval);
			rprj_write_le32 (b, bb->cmpreg? rprj_st_append (cur->st, bb->cmpreg): UT32_MAX);
			ut32 previous = 0;
			for (int i = 1; i < bb->ninstr; i++) {
				const ut32 offset = bb->op_pos[i - 1];
				if (offset <= previous || offset >= bb->size || offset >= UT16_MAX) {
					cur->checkpoint_failed = true;
					return;
				}
				rprj_write_le32 (b, offset);
				previous = offset;
			}
			RAnalSwitchOp *sw = bb->switch_op;
			rprj_write_le32 (b, sw? 1: 0);
			if (sw) {
				rprj_state_write_addr (cur, sw->addr);
				rprj_write_le64 (b, sw->min_val);
				rprj_write_le64 (b, sw->max_val);
				rprj_state_write_addr (cur, sw->def_val);
				rprj_state_write_addr (cur, sw->baddr);
				rprj_state_write_addr (cur, sw->daddr);
				rprj_state_write_addr (cur, sw->vtbl_addr);
				rprj_state_write_addr (cur, sw->jump_addr);
				rprj_write_le64 (b, sw->lowcase);
				rprj_write_le32 (b, sw->dsize);
				rprj_write_le32 (b, sw->amount);
				rprj_write_le32 (b, sw->flags);
				rprj_write_le32 (b, sw->vsize);
				rprj_write_le32 (b, sw->shift);
				rprj_write_le32 (b, sw->reg? rprj_st_append (cur->st, sw->reg): UT32_MAX);
				if (sw->deps_count > R_ANAL_SWITCH_OP_DEPS) {
					cur->checkpoint_failed = true;
					return;
				}
				rprj_write_le32 (b, sw->deps_count);
				for (int i = 0; i < sw->deps_count; i++) {
					rprj_state_write_addr (cur, sw->deps[i]);
				}
				rprj_write_le32 (b, r_list_length (sw->cases));
				RListIter *ci;
				RAnalCaseOp *c;
				r_list_foreach (sw->cases, ci, c) {
					rprj_state_write_addr (cur, c->addr);
					rprj_write_le64 (b, c->value);
					rprj_state_write_addr (cur, c->jump);
				}
			}
		}
		rprj_write_le32 (b, RVecAnalVarPtr_length (&fcn->vars));
		RAnalVar **vp;
		R_VEC_FOREACH (&fcn->vars, vp) {
			RAnalVar *var = *vp;
			rprj_write_le32 (b, var->kind);
			rprj_write_le32 (b, var->delta);
			rprj_write_le32 (b, var->argnum);
			rprj_write_le32 (b, var->comment? rprj_st_append (cur->st, var->comment): UT32_MAX);
			rprj_write_le32 (b, RVecAnalVarAccess_length (&var->accesses));
			RAnalVarAccess *access;
			R_VEC_FOREACH (&var->accesses, access) {
				rprj_write_le64 (b, access->offset);
				rprj_write_le64 (b, access->stackptr);
				rprj_write_le32 (b, access->type);
				rprj_write_le32 (b, access->reg? rprj_st_append (cur->st, access->reg): UT32_MAX);
			}
			rprj_write_le32 (b, RVecAnalVarConstraint_length (&var->constraints));
			RAnalVarConstraint *constraint;
			R_VEC_FOREACH (&var->constraints, constraint) {
				rprj_write_le32 (b, constraint->cond);
				rprj_write_le64 (b, constraint->val);
			}
		}
	}
}

static bool rprj_cp_read32(RPrjCursor *cur, ut64 end, ut32 *v) {
	const ut64 at = r_buf_at (cur->b);
	return at <= end && end - at >= 4 && rprj_read_le32 (cur->b, v);
}

static bool rprj_cp_read64(RPrjCursor *cur, ut64 end, ut64 *v) {
	const ut64 at = r_buf_at (cur->b);
	ut8 data[8];
	if (at > end || end - at < sizeof (data) || !rprj_read_exact (cur->b, data, sizeof (data))) {
		return false;
	}
	*v = r_read_le64 (data);
	return true;
}

static bool rprj_state_read_addr(RPrjCursor *cur, ut64 end, ut64 *addr) {
	if (!cur->relative_state) {
		return rprj_cp_read64 (cur, end, addr);
	}
	R2ProjectAddr a;
	return rprj_cp_read32 (cur, end, &a.mod) && rprj_cp_read64 (cur, end, &a.delta)
		&& rprj_mod_va (cur, &a, addr);
}

#define CP32(v) do { if (!rprj_cp_read32 (cur, end, &(v))) { return false; } } while (0)
#define CP64(v) do { if (!rprj_cp_read64 (cur, end, &(v))) { return false; } } while (0)
#define CPADDR(v) do { if (!rprj_state_read_addr (cur, end, &(v))) { return false; } } while (0)

static bool rprj_checkpoint_switch_load(RPrjCursor *cur, ut64 end, RAnalBlock *bb) {
	ut32 present;
	CP32 (present);
	if (present > 1) {
		return false;
	}
	if (!present) {
		return true;
	}
	ut64 addr, min, max, def;
	CPADDR (addr); CP64 (min); CP64 (max); CPADDR (def);
	RAnalSwitchOp *sw = r_anal_switch_op_new (addr, min, max, def);
	if (!sw) {
		return false;
	}
	r_anal_switch_op_free (bb->switch_op);
	bb->switch_op = sw; /* core owns it, including on rejected restore */
	CPADDR (sw->baddr); CPADDR (sw->daddr); CPADDR (sw->vtbl_addr); CPADDR (sw->jump_addr);
	ut64 low;
	CP64 (low);
	sw->lowcase = (st64)low;
	ut32 dsize, amount, flags, vsize, shift, reg, ndeps, ncases;
	CP32 (dsize); CP32 (amount); CP32 (flags); CP32 (vsize); CP32 (shift);
	CP32 (reg); CP32 (ndeps);
	if (ndeps > R_ANAL_SWITCH_OP_DEPS || dsize > 8 || vsize > 8 || shift > 63 || amount > ST32_MAX) {
		return false;
	}
	sw->dsize = dsize;
	sw->amount = amount;
	sw->flags = flags;
	sw->vsize = vsize;
	sw->shift = shift;
	if (reg != UT32_MAX) {
		const char *name = rprj_st_get (cur->st, reg);
		if (!name) {
			return false;
		}
		sw->reg = r_str_constpool_get (&cur->core->anal->constpool, name);
	}
	sw->deps_count = ndeps;
	for (ut32 i = 0; i < ndeps; i++) {
		CPADDR (sw->deps[i]);
	}
	CP32 (ncases);
	if (ncases > (end - r_buf_at (cur->b)) / (cur->relative_state? 32: 24)) {
		return false;
	}
	for (ut32 i = 0; i < ncases; i++) {
		ut64 a, value, jump;
		CPADDR (a); CP64 (value); CPADDR (jump);
		if (!r_anal_switch_op_add_case (sw, a, value, jump)) {
			return false;
		}
	}
	sw->amount = amount;
	return true;
}

static bool rprj_checkpoint_block_load(RPrjCursor *cur, ut64 end, RAnalFunction *fcn) {
	ut64 addr, cmpval;
	ut32 ninstr, sp, parent, cmpreg;
	CPADDR (addr); CP32 (ninstr); CP32 (sp); CP32 (parent); CP64 (cmpval); CP32 (cmpreg);
	RAnalBlock *bb = r_anal_function_bbget_at (cur->core->anal, fcn, addr);
	if (!bb || ninstr >= UT16_MAX / 2 || ninstr > bb->size) {
		return false;
	}
	bb->stackptr = (st32)sp;
	bb->parent_stackptr = (st32)parent;
	bb->cmpval = cmpval;
	if (cmpreg != UT32_MAX) {
		const char *name = rprj_st_get (cur->st, cmpreg);
		if (!name) {
			return false;
		}
		bb->cmpreg = r_str_constpool_get (&cur->core->anal->constpool, name);
	}
	ut32 previous = 0;
	for (ut32 i = 1; i < ninstr; i++) {
		ut32 offset;
		CP32 (offset);
		if (offset <= previous || offset >= bb->size || offset >= UT16_MAX
			|| !r_anal_bb_set_offset (bb, i, offset)) {
			return false;
		}
		previous = offset;
	}
	bb->ninstr = ninstr;
	return rprj_checkpoint_switch_load (cur, end, bb);
}

static bool rprj_checkpoint_var_load(RPrjCursor *cur, ut64 end, RAnalFunction *fcn) {
	ut32 kind, delta, argnum, comment, naccess, nconstraints;
	CP32 (kind); CP32 (delta); CP32 (argnum); CP32 (comment); CP32 (naccess);
	RAnalVar *var = r_anal_function_get_var (fcn, kind, (st32)delta);
	if (!var || naccess > (end - r_buf_at (cur->b)) / 24) {
		return false;
	}
	var->argnum = (st32)argnum;
	if (comment != UT32_MAX) {
		const char *value = rprj_st_get (cur->st, comment);
		if (!value) {
			return false;
		}
		free (var->comment);
		var->comment = strdup (value);
	}
	for (ut32 i = 0; i < naccess; i++) {
		ut64 offset, stack;
		ut32 type, reg;
		CP64 (offset); CP64 (stack); CP32 (type); CP32 (reg);
		const char *name = reg == UT32_MAX? NULL: rprj_st_get (cur->st, reg);
		if ((reg != UT32_MAX && !name) || type > UT8_MAX
			|| !r_anal_var_set_access (cur->core->anal, var, name, fcn->addr + offset, type, (st64)stack)) {
			return false;
		}
	}
	CP32 (nconstraints);
	if (nconstraints > (end - r_buf_at (cur->b)) / 12) {
		return false;
	}
	RVecAnalVarConstraint_clear (&var->constraints);
	for (ut32 i = 0; i < nconstraints; i++) {
		ut32 cond;
		ut64 val;
		CP32 (cond); CP64 (val);
		RAnalVarConstraint *c = RVecAnalVarConstraint_emplace_back (&var->constraints);
		if (!c) {
			return false;
		}
		c->cond = cond;
		c->val = val;
	}
	return true;
}

static bool rprj_checkpoint_load(RPrjCursor *cur, ut64 end) {
	ut32 count;
	CP32 (count);
	if (count != r_list_length (r_anal_get_fcns (cur->core->anal))) {
		return false;
	}
	for (ut32 i = 0; i < count; i++) {
		ut64 addr, stack, bp, save;
		ut32 ninstr, pop, flags, nblocks, nvars;
		CPADDR (addr); CP32 (ninstr); CP64 (stack); CP64 (bp); CP64 (save);
		CP32 (pop); CP32 (flags); CP32 (nblocks);
		RAnalFunction *fcn = r_anal_get_function_at (cur->core->anal, addr);
		if (!fcn || nblocks != RVecAnalBlockPtr_length (&fcn->bbs) || ninstr > ST32_MAX) {
			return false;
		}
		fcn->stack = (st64)stack;
		fcn->bp_off = (st64)bp;
		fcn->reg_save_area = save;
		fcn->stack_pop = (st32)pop;
		fcn->bp_frame = flags & 1;
		fcn->bp_from_sp = flags & 2;
		fcn->attrs &= ~(R_ANAL_FCN_ATTR_VARIADIC | R_ANAL_FCN_ATTR_PURE);
		fcn->attrs |= (flags & 4? R_ANAL_FCN_ATTR_VARIADIC: 0)
			| (flags & 8? R_ANAL_FCN_ATTR_PURE: 0);
		for (ut32 j = 0; j < nblocks; j++) {
			if (!rprj_checkpoint_block_load (cur, end, fcn)) {
				return false;
			}
		}
		fcn->ninstr = ninstr;
		fcn->meta.numcallrefs = -1;
		CP32 (nvars);
		if (nvars != RVecAnalVarPtr_length (&fcn->vars)) {
			return false;
		}
		for (ut32 j = 0; j < nvars; j++) {
			if (!rprj_checkpoint_var_load (cur, end, fcn)) {
				return false;
			}
		}
	}
	return r_buf_at (cur->b) == end;
}

#undef CP32
#undef CP64
#undef CPADDR
