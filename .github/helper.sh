#!/bin/bash
#
# @file helper.sh
# @brief Helper functions for building and managing the project.
#
# This script contains the helper functions the build and check scripts use:
# listing the code files, cleaning build directories, building the test app
# and creating the shared and static libraries. These functions are meant to
# be sourced by other scripts, such as build.sh, to facilitate common tasks.
#
# @usage
# Source this script in other bash scripts to use the provided functions:
#   source /path/to/helper.sh;
#
# Functions provided:
# - get_files_to_compile: Retrieves a list of header and source files to compile.
# - clean_directory: Cleans up a specified directory.
# - build_app: Builds the main application executable.
# - create_libraries: Creates shared and static libraries from source files.
# - remove_precompiled_headers: Removes precompiled header files from a specified directory.
# - clean_project_precompiled_headers: Cleans precompiled header files from the project directories.

# Settings.
MARCH=${MARCH:-native};   # The gcc -march target; the release workflow sets x86-64-v2.
# The family's gcc warning flags: the one set the family's libraries share,
# on top of the -Wall -Werror -pedantic-errors that every compile already
# uses. Both compile lines below add them through this variable, so the two
# lines never drift apart.
FAMILY_WARNING_FLAGS='-Wextra -Werror=return-mismatch -Werror=int-conversion -Werror=implicit-function-declaration -Werror=incompatible-pointer-types -Wconversion -Wdouble-promotion -Wformat=2 -Wformat-overflow=2 -Wformat-truncation=2 -Wwrite-strings -Wcast-qual -Wmissing-prototypes -Wmissing-declarations -Wstrict-prototypes -Wold-style-definition -Wshadow -Wnull-dereference -Wcast-align=strict -Wpointer-arith -Wundef -Wvla -Walloca -Wredundant-decls -Wjump-misses-init -Wlogical-op -Wduplicated-cond -Wduplicated-branches -Winit-self -Warray-bounds=2 -Wshift-overflow=2 -Wstringop-overflow=4 -Wbad-function-cast -Wnested-externs';

# Function to get the list of code files to compile.
#
# Arguments:
#   $1 - Space-separated list of directories to search for code files.
#
# Outputs:
#   Space-separated list of .h and .c files found in the specified directories.
#
# Usage:
#   files_to_compile=$(get_files_to_compile "$SEARCH_PATHS");
get_files_to_compile() {
  # Get arguments.
  local code_search_paths=$1;

  # List the header files. The local variable is declared first, so the
  # command's failure stays visible in $?.
  local header_files;
  header_files=$(find $code_search_paths -maxdepth 3 -type f -name "*.h" ! -path '*/\.*' | sort);
  if [ $? -ne 0 ]; then
    echo "Error: Could not list the header files in $code_search_paths.";
    exit 1;
  fi

  # List the source files.
  local source_files;
  source_files=$(find $code_search_paths -maxdepth 3 -type f -name "*.c" ! -path '*/\.*' | sort);
  if [ $? -ne 0 ]; then
    echo "Error: Could not list the source files in $code_search_paths.";
    exit 1;
  fi

  echo "$header_files $source_files";
}

# Function to clean up a directory.
#
# Arguments:
#   $1 - Directory to clean up.
#
# Usage:
#   clean_directory "$DIR_PATH";
clean_directory() {
  local dir=$1;
  rm -rf "$dir" && mkdir -p "$dir";
}

# Function to build the project.
#
# Arguments:
#   $1 - Space-separated list of files to compile.
#   $2 - Path to the build directory.
#   $3 - Name of the application to be created.
#   $4 - Space-separated list of dependencies for the build.
#   $5 - Path to the directory where the binary should be moved.
#
# Usage:
#   build_app "$FILES_TO_COMPILE" "$BUILD_PATH" "$APP_NAME" "$DEPENDENCIES" "$BIN_PATH";
build_app() {
  # Get arguments.
  local files_to_compile=$1;
  local build_path=$2;
  local app_name=$3;
  local dependencies=$4;
  local bin_path=$5;
  local current_path;
  current_path=$(pwd);
  if [ $? -ne 0 ]; then
    echo "Error: Could not read the current path.";
    exit 1;
  fi

  # Clean up build and bin folder.
  clean_directory "$build_path";
  clean_directory "$bin_path";

  # Go to the build path.
  cd "$build_path" || exit;

  # Compile the given files.
  gcc -O3 -march="$MARCH" -ffp-contract=off -g -fpic -save-temps -Wall -Werror -pedantic-errors -std=c11 $FAMILY_WARNING_FLAGS -o "$app_name" $files_to_compile $dependencies;
  if [ $? -ne 0 ]; then
    echo "Compile Failed!";
    exit 1;
  fi

  # Add executable permissions to the build app.
  local app_file="$build_path/$app_name";
  if [ -f "$app_file" ]; then
    chmod +x "$app_file";
  fi

  # Move the executable to the bin directory.
  mv $app_name $bin_path || exit;

  # Go back to where we were before.
  cd "$current_path" || exit;
}

# Function to create shared and static libraries.
#
# Arguments:
#   $1 - Space-separated list of files to compile.
#   $2 - Path to the build directory.
#   $3 - Base name of the library to be created.
#   $4 - Space-separated list of dependencies for the build.
#   $5 - Path to the directory where the libraries should be moved.
#
# Usage:
#   create_libraries "$FILES_TO_COMPILE" "$BUILD_PATH" "$LIBRARY_NAME" "$DEPENDENCIES" "$BIN_PATH";
create_libraries() {
  # Get arguments.
  local files_to_compile=$1;
  local build_path=$2;
  local library_name=$3;
  local dependencies=$4;
  local bin_path=$5;
  local current_path;
  current_path=$(pwd);
  if [ $? -ne 0 ]; then
    echo "Error: Could not read the current path.";
    exit 1;
  fi

  # Clean up build folder and previous compiled libraries.
  clean_directory "$build_path";
  rm -rf "$bin_path/$library_name.so";
  rm -rf "$bin_path/$library_name.a";

  # Go to the build path.
  cd "$build_path" || exit;

  # Build the objects for the library.
  gcc -O3 -shared -march="$MARCH" -ffp-contract=off -g -fpic -save-temps -Wall -Werror -pedantic-errors -std=c11 $FAMILY_WARNING_FLAGS $files_to_compile $dependencies;
  if [ $? -ne 0 ]; then
    echo "Compile Failed!";
    exit 1;
  fi

  # Get the object files to include in the library.
  local obj_files;
  obj_files=$(find $build_path -type f -name "*.o" ! -path '*/\.*' | sort);
  if [ $? -ne 0 ]; then
    echo "Error: Could not list the object files in $build_path.";
    exit 1;
  fi

  # Create single shared library file from the object module(s).
  gcc -shared -Wno-undef -Wl,-soname,$library_name.so -o $library_name.so $obj_files $dependencies -L$build_path;
  if [ $? -ne 0 ]; then
    echo "Compile Failed!";
    exit 1;
  fi

  # Create the static library (archive) from the object files using the ar tool.
  ar rcs "$build_path/$library_name.a" $obj_files;
  if [ $? -ne 0 ]; then
    echo "Error: Could not create the static library.";
    exit 1;
  fi

  # Move the libraries to the bin directory.
  mv "$build_path/$library_name.so" "$bin_path" || exit;
  mv "$build_path/$library_name.a" "$bin_path" || exit;

  # Go back to where we were before.
  cd "$current_path" || exit;
}

# Function to remove precompiled header files from a specified directory.
#
# Arguments:
#   $1 - Path to the directory to clean.
#
# Usage:
#   remove_precompiled_headers "/path/to/directory";
remove_precompiled_headers() {
  # Get arguments.
  local dir_path="$1";

  # Get the list of precompiled header files to remove.
  local precompiled_files;
  precompiled_files=$(find "$dir_path" -maxdepth 3 -type f -name "*.h.gch" ! -path '*/\.*' | sort);
  if [ $? -ne 0 ]; then
    echo "Error: Could not list the precompiled header files in $dir_path.";
    exit 1;
  fi

  # Remove the precompiled header files.
  for file in $precompiled_files; do
    local precompiled_file_name;
    precompiled_file_name=$(basename "$file");
    if [ $? -ne 0 ]; then
      echo "Error: Could not read the name of $file.";
      exit 1;
    fi
    echo "Removing precompiled header file $precompiled_file_name from $dir_path...";
    rm -rf "$file";
  done
}

# Function to clean precompiled header files from the project directories.
#
# Arguments:
#   $1 - Path to the root of the project.
#
# Usage:
#   clean_project_precompiled_headers "/path/to/project";
clean_project_precompiled_headers() {
  # Get arguments.
  local project_path=$1;

  # Validate the project path argument.
  if [ -z "$project_path" ]; then
    echo "Error: Project path must be provided.";
    exit 1;
  fi

  # Remove precompiled header files from specified directories.
  remove_precompiled_headers "$project_path/src";
  remove_precompiled_headers "$project_path/include";
  remove_precompiled_headers "$project_path/tests";
}
