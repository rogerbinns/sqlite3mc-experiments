# $NetBSD$

BUILDLINK_TREE+=	sqlite3mc

.if !defined(SQLITE3MC_BUILDLINK3_MK)
SQLITE3MC_BUILDLINK3_MK:=

BUILDLINK_API_DEPENDS.sqlite3mc+=	sqlite3mc>=2.8.0
BUILDLINK_PKGSRCDIR.sqlite3mc?=		../../databases/sqlite3mc
# The headers are in include/sqlite3mc (sqlite3.h there is the one of
# SQLite3 Multiple Ciphers, not the one of databases/sqlite3).
BUILDLINK_INCDIRS.sqlite3mc?=		include/sqlite3mc

.include "../../security/argon2/buildlink3.mk"
.include "../../security/openssl/buildlink3.mk"
.endif	# SQLITE3MC_BUILDLINK3_MK

BUILDLINK_TREE+=	-sqlite3mc
