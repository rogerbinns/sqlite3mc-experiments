/*
** Test helper: a scripted SQLITE3MC_ASKPASS program (Windows and POSIX).
** Answers are taken from ASKPASS_ANSWERS, one per call, separated by '|';
** the answer CANCEL exits with status 1. Every call is logged to
** ASKPASS_LOG (kind and prompt text on one line); the call counter is kept
** in ASKPASS_LOG.count.
*/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char** argv)
{
  const char* zLog = getenv("ASKPASS_LOG");
  const char* zAnswers = getenv("ASKPASS_ANSWERS");
  const char* zKind = getenv("SQLITE3MC_ASKPASS_KIND");
  char zCount[1024];
  int n = 0, i;
  FILE* f;
  const char* p;
  if (zLog == NULL || zAnswers == NULL) return 2;
  snprintf(zCount, sizeof(zCount), "%s.count", zLog);
  f = fopen(zCount, "r");
  if (f) { if (fscanf(f, "%d", &n) != 1) n = 0; fclose(f); }
  ++n;
  f = fopen(zCount, "w");
  if (f) { fprintf(f, "%d\n", n); fclose(f); }
  f = fopen(zLog, "a");
  if (f)
  {
    fprintf(f, "%s\t", zKind ? zKind : "?");
    for (p = argc > 1 ? argv[1] : ""; *p; ++p) fputc((*p == '\n' || *p == '\r') ? ' ' : *p, f);
    fputc('\n', f);
    fclose(f);
  }
  p = zAnswers;
  for (i = 1; i < n && p; ++i) { p = strchr(p, '|'); if (p) ++p; }
  if (p == NULL) return 1;
  {
    size_t len = strcspn(p, "|");
    if (len == 6 && strncmp(p, "CANCEL", 6) == 0) return 1;
    fwrite(p, 1, len, stdout);
    fputc('\n', stdout);
  }
  return 0;
}
