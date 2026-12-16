// A function or type that the file defines is not the library's of the
// same name, also where it is used before its definition.
#include "mbedtls/ecp.h"

typedef struct { int id; const char *name; } mbedtls_ecp_curve_info;

static const mbedtls_ecp_curve_info *mbedtls_ecp_curve_info_from_name(const char *name);

void before(void) {
  mbedtls_ecp_curve_info_from_name("secp256r1");
}

static const mbedtls_ecp_curve_info *mbedtls_ecp_curve_info_from_name(const char *name) {
  (void)name;
  return 0;
}

void after(mbedtls_ecp_group *grp) {  // expect: EC | domain parameters |  |
  mbedtls_ecp_curve_info_from_name("secp256r1");
  mbedtls_ecp_group_init(grp);  // expect:  | library |  |
}

// A definition in an #if branch is a replacement for some builds only:
// where the branch is not compiled, the call is the library's.
#if MBEDTLS_VERSION_NUMBER < 0x02000000
static const mbedtls_ecp_curve_info *mbedtls_ecp_curve_list(void) {
  return 0;
}
#endif

void list(void) {
  mbedtls_ecp_curve_list();  // expect:  | library |  |
}

// In the branch that holds the definition, the call is the file's.
#ifdef OWN_CURVES
static const mbedtls_ecp_curve_info *mbedtls_ecp_curve_info_from_grp_id(int id) {
  (void)id;
  return 0;
}

void same_branch(void) {
  mbedtls_ecp_curve_info_from_grp_id(1);
}
#endif
