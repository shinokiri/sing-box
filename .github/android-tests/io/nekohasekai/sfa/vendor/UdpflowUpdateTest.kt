package io.nekohasekai.sfa.vendor

import io.nekohasekai.sfa.update.UpdateTrack
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class UdpflowUpdateTest {
    private fun guarded(code: Int, version: String) =
        GitHubUpdateChecker.VersionMetadata(code, version, "1".repeat(64), 2)

    @Test
    fun ignoresUnguardedOrDamagedMetadata() {
        val valid = guarded(1000061, "1.14.0-udpflow")
        for (metadata in listOf(valid.copy(guardApi = 1), valid.copy(guardApi = 0), valid.copy(apkSha256 = ""))) {
            assertNull(selectUdpflowUpdate(listOf(release()), UpdateTrack.STABLE, 1000060) { metadata })
        }
        val chosen = checkNotNull(selectUdpflowUpdate(listOf(release()), UpdateTrack.STABLE, 1000060) { valid })
        assertEquals(valid.guardApi, chosen.guardApi)
        assertEquals(valid.apkSha256, chosen.apkSha256)
    }

    @Test
    fun betaOffersOneGuardedRevisionToPreviewAndOrdinaryClients() {
        val ordinary = "1.15.0-beta.5-udpflow.1"
        val guardedRevision = "1.15.0-beta.5-udpflow.2"
        val entries = listOf(ordinary, guardedRevision).map { release(it).copy(prerelease = true) }
        val candidate = guarded(1000446, guardedRevision)
        for (current in listOf(1000431, 1000444, 1000446)) {
            for (feed in listOf(entries, entries.reversed())) {
                val update = selectUdpflowUpdate(feed, UpdateTrack.BETA, current) {
                    if (it.tagName == "v$ordinary") GitHubUpdateChecker.VersionMetadata(1000444, ordinary) else candidate
                }
                if (current < candidate.versionCode) {
                    assertEquals(guardedRevision, update?.versionName)
                    assertEquals(candidate.apkSha256, update?.apkSha256)
                    assertEquals(candidate.guardApi, update?.guardApi)
                } else {
                    assertNull(update)
                }
                assertNull(selectUdpflowUpdate(feed, UpdateTrack.STABLE, current) { candidate })
            }
        }
    }

    private fun release(version: String = "1.14.0-udpflow") = GitHubUpdateChecker.GitHubRelease(
        tagName = "v$version",
        htmlUrl = "https://github.com/shinokiri/sing-box/releases/tag/v$version",
        assets = listOf(
            GitHubUpdateChecker.GitHubAsset("SFA-$version-arm64-v8a.apk", "https://example.com/arm64.apk", 123),
            GitHubUpdateChecker.GitHubAsset("SFA-$version-x86_64.apk", "https://example.com/x86.apk", 456),
        ),
    )

    @Test
    fun checksTheFork() {
        assertEquals("https://api.github.com/repos/shinokiri/sing-box/releases?per_page=100", GitHubUpdateChecker.RELEASES_URL)
        assertEquals("https://api.github.com/repos/shinokiri/sing-box/releases/latest", GitHubUpdateChecker.LATEST_RELEASE_URL)
    }

    @Test
    fun stableChecksReadOnlyLatestEvenWhenAlreadyCurrent() {
        for (currentCode in listOf(1000060, 1000061, 1000062)) {
            val urls = mutableListOf<String>()
            val releases = getUdpflowReleases(UpdateTrack.STABLE) { url ->
                urls += url
                // A history request returns an array, which must not be used here.
                if (url == GitHubUpdateChecker.LATEST_RELEASE_URL) Json.encodeToString(release())
                else Json.encodeToString(List(100) { release() })
            }
            var metadataRequests = 0
            val update = selectUdpflowUpdate(releases, UpdateTrack.STABLE, currentCode) {
                metadataRequests++
                guarded(1000061, "1.14.0-udpflow")
            }
            assertEquals(listOf(GitHubUpdateChecker.LATEST_RELEASE_URL), urls)
            assertEquals(1, metadataRequests)
            assertEquals(if (currentCode < 1000061) 1000061 else null, update?.versionCode)
        }
    }

    @Test
    fun betaChecksStillReadThePrereleaseFeed() {
        val urls = mutableListOf<String>()
        val releases = getUdpflowReleases(UpdateTrack.BETA) { url ->
            urls += url
            Json.encodeToString(listOf(release().copy(prerelease = true), release()))
        }
        assertEquals(listOf(GitHubUpdateChecker.RELEASES_URL), urls)
        assertEquals(2, releases.size)
        assertEquals(true, releases.first().prerelease)
    }

    @Test
    fun incompleteLatestDoesNotTriggerAHistoryScan() {
        var requests = 0
        val releases = getUdpflowReleases(UpdateTrack.STABLE) { url ->
            requests++
            assertEquals(GitHubUpdateChecker.LATEST_RELEASE_URL, url)
            Json.encodeToString(release())
        }
        assertNull(selectUdpflowUpdate(releases, UpdateTrack.STABLE, 1000060) { null })
        assertEquals(1, requests)
    }

    @Test
    fun higherVersionCodeWithTheSameDisplayNameIsAnUpdate() {
        val update = selectUdpflowUpdate(listOf(release()), UpdateTrack.STABLE, 1000060) {
            guarded(1000061, "1.14.0-udpflow")
        }
        assertEquals(1000061, update?.versionCode)
        assertEquals("1.14.0-udpflow", update?.versionName)
        assertEquals("https://example.com/arm64.apk", update?.downloadUrl)
        assertEquals(123L, update?.fileSize)
    }

    @Test
    fun forkRevisionsAreStableUpdatesBeforeTheNextOfficialVersion() {
        val versions = listOf("1.14.0-udpflow", "1.14.0-udpflow.1", "1.14.0-udpflow.2", "1.14.1-udpflow")
        val releases = versions.map { version ->
            val url = "https://github.com/shinokiri/sing-box/releases/download/v$version/SFA-$version-arm64-v8a.apk"
            release(version).copy(assets = listOf(GitHubUpdateChecker.GitHubAsset("SFA-$version-arm64-v8a.apk", url, 123)))
        }
        for (index in 1 until versions.size) {
            val update = selectUdpflowUpdate(releases.take(index + 1).reversed(), UpdateTrack.STABLE, 1000061 + index) {
                val version = it.tagName.removePrefix("v")
                guarded(1000062 + versions.indexOf(version), version)
            }
            assertEquals(versions[index], update?.versionName)
            assertEquals(1000062 + index, update?.versionCode)
            assertEquals(false, update?.isPrerelease)
            assertEquals(releases[index].assets.single().browserDownloadUrl, update?.downloadUrl)
        }
    }

    @Test
    fun doesNotOfferAnUninstallableEqualOrLowerCode() {
        for (code in listOf(0, 730, 1000060)) {
            assertNull(selectUdpflowUpdate(listOf(release("1.15.0-udpflow")), UpdateTrack.STABLE, 1000060) {
                guarded(code, "1.15.0-udpflow")
            })
        }
    }

    @Test
    fun stableTrackSkipsDraftsAndPrereleases() {
        for (release in listOf(release().copy(draft = true), release().copy(prerelease = true))) {
            assertNull(selectUdpflowUpdate(listOf(release), UpdateTrack.STABLE, 1000060) {
                error("Excluded releases must not request their metadata")
            })
        }
    }

    @Test
    fun betaTrackCanSelectAPrerelease() {
        val update = selectUdpflowUpdate(listOf(release().copy(prerelease = true)), UpdateTrack.BETA, 1000060) {
            guarded(1000061, "1.14.0-udpflow")
        }
        assertEquals(true, update?.isPrerelease)
    }

    @Test
    fun betaHistoryCanSkipIncompleteReleases() {
        val releases = listOf(release("1.14.2-udpflow"), release("1.14.1-udpflow").copy(assets = emptyList()), release())
        val update = selectUdpflowUpdate(releases, UpdateTrack.BETA, 1000060) {
            when (it.tagName) {
                "v1.14.2-udpflow" -> null
                "v1.14.1-udpflow" -> guarded(1000063, "1.14.1-udpflow")
                else -> guarded(1000061, "1.14.0-udpflow")
            }
        }
        assertEquals("1.14.0-udpflow", update?.versionName)
    }

    @Test
    fun choosesTheHighestCodeRegardlessOfApiOrdering() {
        val releases = listOf(release(), release("1.14.1-udpflow"))
        for (ordered in listOf(releases, releases.reversed())) {
            val update = selectUdpflowUpdate(ordered, UpdateTrack.STABLE, 1000060) {
                if (it.tagName == "v1.14.0-udpflow") guarded(1000061, "1.14.0-udpflow")
                else guarded(1000062, "1.14.1-udpflow")
            }
            assertEquals("1.14.1-udpflow", update?.versionName)
        }
    }

    @Test
    fun rejectsMetadataFromAnotherReleaseAndWrongArchitecture() {
        assertNull(selectUdpflowUpdate(listOf(release()), UpdateTrack.STABLE, 1000060) {
            guarded(1000061, "1.14.1-udpflow")
        })
        assertNull(selectUdpflowUpdate(listOf(release().copy(assets = release().assets.drop(1))), UpdateTrack.STABLE, 1000060) {
            guarded(1000061, "1.14.0-udpflow")
        })
    }
}
