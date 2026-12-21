// SPDX-License-Identifier: GPL-2.0-only
// Thin DirtyFrag backend adapter: the executable entry forwards to the
// procedure module under cve_2026_43284/.
#include "cve_2026_43284_backend.h"

#include "cve_2026_43284/dirtyfrag_procedure.h"

int cve_2026_43284_backend_run(int argc, char **argv) {
    return dirtyfrag_procedure_run(argc, argv);
}

int main(int argc, char **argv) {
    return cve_2026_43284_backend_run(argc, argv);
}
