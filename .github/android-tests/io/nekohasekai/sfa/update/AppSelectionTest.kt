package io.nekohasekai.sfa.update

import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.junit.Assert.*
import org.junit.Test

class AppSelectionTest {
    private val a = "a".repeat(64)
    private val b = "b".repeat(64)
    private val old = AppSelection(2, "Test", listOf("a.old"), listOf(14000), listOf(b, a))

    @Test fun choicesRoundTripWithoutProfileData() {
        val raw = Json.encodeToString(old)
        assertEquals(old, Json.decodeFromString<AppSelection>(raw))
        for (key in listOf("dns", "deny", "resolver", "secret", "outbound", "server", "approval")) {
            assertFalse(raw.contains(key))
        }
        assertTrue(raw.contains("snell_pins"))
    }

    @Test fun refreshesUidsAndKeepsSelectedOrder() {
        val current = old.updated(listOf("a.old", "b.new", "b.new"), listOf(a, b, b)) { 15000 }
        assertEquals(listOf(a, b), current.relays)
        assertEquals(listOf("a.old", "b.new"), current.packages)
        assertEquals(listOf(15000), current.uids)
        assertFalse(current.includes("a.old", 14000))
        assertFalse(current.includes("c.other", 15000))
        assertTrue(current.includes("a.old", 15000))
        assertEquals(old, Json.decodeFromString<AppSelection>(Json.encodeToString(old)))
    }

    @Test fun preventsEmptyOrStaleSelection() {
        val catalog = AppCatalog(
            old, listOf(PickerRow("a.old", "Old", true), PickerRow("b.current", "Current")),
            listOf(PickerRow(a, "", true), PickerRow(b, "Backup")), true,
        )
        val apps = listOf("b.current")
        assertFalse(catalog.canSave(old.packages, old.relays))
        assertFalse(catalog.canSave(emptyList(), old.relays))
        assertFalse(catalog.canSave(apps, emptyList()))
        assertFalse(catalog.canSave(apps, listOf(a)))
        assertTrue(catalog.canSave(apps, old.relays))
        assertFalse(catalog.copy(profileAvailable = false).canSave(apps, old.relays))
        assertThrows(IllegalArgumentException::class.java) { old.updated(apps, listOf(a)) { 1000 } }
    }
}
