// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * AArch64 Arch-Specific ELF operations
 * symbol relocation, header verification etc.
 */

#include <errno.h>
#include <string.h>
#include <trace.h>

#include <elf_load.h>

#include "elf_priv.h"

/*
 * relocate the shared or executable object to l_addr
 * kva is process's own mapping of the obj LOAD which
 * contains .got, .got.plt and .data.rel.ro
 */
int elf_relocate(struct elf_obj *obj, struct elf_obj *scope,
	void *l_addr, void *kva)
{
	Elf64_Ehdr *hdr = obj->hdr;
	const Elf64_Shdr *shdr = obj->shdr;
	Elf64_Sym *dynsym = obj->dynsym;
	const Elf64_Shdr *sh = NULL;
	size_t relnr = 0;
	Elf64_Sym *sym = NULL;
	int symndx = 0;
	int symtyp = 0;
	void **reloc_addr = NULL;

	for (sh = shdr; sh < shdr + hdr->e_shnum; sh++) {
		if (sh->sh_type == SHT_RELA) {
			Elf64_Rela *rela = NULL;
			Elf64_Rela *relatab = NULL;

			relatab = obj->kva + sh->sh_addr;
			relnr = sh->sh_size / sizeof(Elf64_Rela);

			LMSG("%s %p relnr=%ld @ %s\n", obj->name, l_addr, (long)relnr,
					obj->shstr + sh->sh_name);

			for (rela = relatab; rela < relatab + relnr; rela++) {
				symndx = ELF64_R_SYM(rela->r_info);
				symtyp = ELF64_R_TYPE(rela->r_info);
				if (symndx >= obj->symnum)
					return -EINVAL;
				sym = &dynsym[symndx];

				reloc_addr = kva + rela->r_offset;
				if (!elf_reloc_addr_ok(obj, rela->r_offset))
					return -EINVAL;
				switch (symtyp) {
				case R_AARCH64_RELATIVE:
					*reloc_addr = l_addr + rela->r_addend;
					break;
				case R_AARCH64_GLOB_DAT:
				case R_AARCH64_JUMP_SLOT:
					if ((sym->st_shndx == SHN_UNDEF) ||
						(sym->st_shndx >= hdr->e_shnum))
						*reloc_addr = elf_dynsym(scope,
								obj->dynstr + sym->st_name);
					else
						*reloc_addr = l_addr + sym->st_value;
					*reloc_addr += rela->r_addend;
					if (rela->r_addend)
						LMSG("addend %lx\n", rela->r_addend);
					break;
				case R_AARCH64_ABS32:
				case R_AARCH64_ABS64:
					*reloc_addr += (Elf64_Addr)l_addr + sym->st_value;
					*reloc_addr += rela->r_addend;
					break;
				case R_AARCH64_COPY:
					LMSG("R_AARCH64_COPY %lx\n", sym->st_size);
					if (!elf_reloc_addr_ok(obj, sym->st_value) ||
						sym->st_size > obj->size)
						return -EINVAL;
					memcpy(reloc_addr, obj->kva + sym->st_value, sym->st_size);
					break;
				default:
					EMSG("undefined symbol type %d\n", symtyp);
					return -EINVAL;
				}
			}
		}
	}

	return 0;
}
