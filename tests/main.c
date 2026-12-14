#include <stdlib.h>
#include "sha256_unit_tests.h"

/**
 * Main Unit Testing controller function.
 *
 * @return int
 *   EXIT_SUCCESS when every test passed, otherwise EXIT_FAILURE.
 */
int main(void) {
  if (run_sha256_unit_tests() == EXIT_FAILURE) {
    // Unit tests failed.
    return EXIT_FAILURE;
  }
  // Unit tests succeeded.
  return EXIT_SUCCESS;
}
