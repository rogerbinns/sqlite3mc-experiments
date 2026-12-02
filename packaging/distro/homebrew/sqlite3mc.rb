# Homebrew formula for SQLite3 Multiple Ciphers (macOS and Linux).
# See docs/distro-packaging.md of the upstream source.
class Sqlite3mc < Formula
  desc "SQLite3 encryption extension with support for multiple ciphers"
  homepage "https://utelle.github.io/SQLite3MultipleCiphers/"
  url "https://github.com/utelle/SQLite3MultipleCiphers/archive/refs/tags/v2.8.0.tar.gz"
  sha256 "07551bca9a108605dfef61db2ccec5eed5ba8fbb78ffed550386f0a25f234fee"
  license all_of: ["MIT", "CC0-1.0", :public_domain]
  head "https://github.com/utelle/SQLite3MultipleCiphers.git", branch: "main"

  depends_on "cmake" => :build
  depends_on "pkgconf" => :build
  depends_on "argon2"
  depends_on "openssl@3"
  depends_on "readline"

  def install
    # SQLITE3MC_CRYPTO=system: OpenSSL and libargon2 provide the cryptographic
    # primitives; only Ascon, AEGIS and RC4 stay bundled.
    args = %w[
      -DSQLITE3MC_CRYPTO=system
      -DSQLITE_ENABLE_SESSION=ON
      -DSQLITE_ENABLE_PREUPDATE_HOOK=ON
      -DSQLITE3MC_SHELL_NAME=sqlite3mc
      -DSQLITE3MC_SHELL_LINE_EDITING=readline
      -DSQLITE3MC_BUILD_TESTS=OFF
    ]
    system "cmake", "-S", ".", "-B", "build", *args, *std_cmake_args
    system "cmake", "--build", "build"
    system "cmake", "--install", "build"
  end

  test do
    (testpath/"test.c").write <<~C
      #include <sqlite3mc.h>
      #include <string.h>
      int main(void) {
        sqlite3 *db;
        sqlite3_stmt *st;
        int n = -1;
        if (sqlite3_open("test.db", &db) || sqlite3_key(db, "secret", 6) ||
            sqlite3_exec(db, "CREATE TABLE t(x); INSERT INTO t VALUES (1);", 0, 0, 0))
          return 1;
        sqlite3_close(db);
        sqlite3_open("test.db", &db);
        sqlite3_key(db, "secret", 6);
        if (sqlite3_prepare_v2(db, "SELECT count(*) FROM t", -1, &st, 0) || sqlite3_step(st) != SQLITE_ROW)
          return 2;
        n = sqlite3_column_int(st, 0);
        sqlite3_finalize(st);
        sqlite3_close(db);
        sqlite3_open("test.db", &db);
        sqlite3_key(db, "wrong", 5);
        if (sqlite3_exec(db, "SELECT count(*) FROM t", 0, 0, 0) != SQLITE_NOTADB)
          return 3;
        sqlite3_close(db);
        return n == 1 ? 0 : 4;
      }
    C
    flags = shell_output("pkgconf --cflags --libs sqlite3mc").split
    system ENV.cc, "test.c", "-o", "test", *flags
    system "./test"
    assert_match "SQLite3 Multiple Ciphers",
                 shell_output("#{bin}/sqlite3mc :memory: 'SELECT sqlite3mc_version()'")
    refute_equal "SQLite format 3\0", File.binread(testpath/"test.db", 16)
  end
end
