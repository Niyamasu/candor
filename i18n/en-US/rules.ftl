# Cleanup rule text: titles, descriptions, benefits and rule-file problems. Ids start with "rules-".
# Rule files under /rules name these ids; they never hold display text.

rules-problem-schema = { $field }: the value does not match the rule schema.
rules-problem-missing-reference = { $rule }: every rule needs at least one source with an https address.
rules-problem-advanced-without-os-command = { $rule }: Advanced rules may only run a Windows tool.
rules-problem-os-command-not-advanced = { $rule }: rules that run a Windows tool must be Advanced.
rules-problem-bad-root = { $rule }: a root must start with a known folder or an environment variable.
rules-problem-protected-root = { $rule }: a root lies in a protected area.
rules-problem-bad-glob = { $rule }: a pattern is not valid.
rules-problem-follows-reparse-points = { $rule }: rules may not follow links.
rules-problem-hydrates-cloud-files = { $rule }: rules must skip cloud files.
rules-problem-bad-version = { $rule }: a version must look like 1.2.3.
rules-problem-duplicate-id = { $rule }: two rules share this id.
rules-problem-bad-message-id = { $rule }: a text field must name a rules- message.
rules-problem-roots-do-not-fit-kind = { $rule }: the roots do not fit what the rule looks for.

## Rule text (one title, description and benefit per rule in /rules).

rules-win-user-temp-title = Old temporary files
rules-win-user-temp-description = Files in your temporary folder that no program has changed for 7 days. Programs that are still running may lose half-finished temporary work; files in use are skipped.
rules-win-user-temp-benefit = Frees the space these leftovers take. They go to quarantine first, so you can restore them until you purge.

rules-win-crash-dumps-title = Program crash dumps
rules-win-crash-dumps-description = Memory dumps Windows wrote when programs crashed. You lose the evidence a developer or support team would need to find the cause of those crashes; they are not recreated.
rules-win-crash-dumps-benefit = Frees the space of the dumps; each dump can be large. Look at each one before you select it.

rules-browser-chrome-cache-title = Google Chrome cache
rules-browser-chrome-cache-description = Copies of web pages, scripts and shader programs Chrome keeps to load sites faster. Sites load more slowly once while Chrome downloads them again. Your bookmarks, history, passwords and cookies are not touched. Chrome must be closed.
rules-browser-chrome-cache-benefit = Frees the cache space until Chrome fills it again.

rules-browser-edge-cache-title = Microsoft Edge cache
rules-browser-edge-cache-description = Copies of web pages, scripts and shader programs Edge keeps to load sites faster. Sites load more slowly once while Edge downloads them again. Your favorites, history, passwords and cookies are not touched. Edge must be closed.
rules-browser-edge-cache-benefit = Frees the cache space until Edge fills it again.

rules-browser-firefox-cache-title = Mozilla Firefox cache
rules-browser-firefox-cache-description = Copies of web pages and scripts Firefox keeps to load sites faster. Sites load more slowly once while Firefox downloads them again. Your bookmarks, history, passwords and cookies are not touched. Firefox must be closed.
rules-browser-firefox-cache-benefit = Frees the cache space until Firefox fills it again.

rules-privacy-chrome-cookies-title = Google Chrome cookies
rules-privacy-chrome-cookies-description = The cookie store of the Chrome profiles you chose, moved whole to quarantine with a manifest. You will be signed out of websites, because cookies hold sign-in information. History, form data, bookmarks and passwords are not touched. Chrome must be closed.
rules-privacy-chrome-cookies-benefit = Removes the stored cookies of the chosen profiles; the space freed is small.

rules-privacy-edge-cookies-title = Microsoft Edge cookies
rules-privacy-edge-cookies-description = The cookie store of the Edge profiles you chose, moved whole to quarantine with a manifest. You will be signed out of websites, because cookies hold sign-in information. History, form data, favorites and passwords are not touched. Edge must be closed.
rules-privacy-edge-cookies-benefit = Removes the stored cookies of the chosen profiles; the space freed is small.

rules-privacy-firefox-cookies-title = Mozilla Firefox cookies
rules-privacy-firefox-cookies-description = The cookie store of the Firefox profiles you chose, moved whole to quarantine with a manifest. You will be signed out of websites, because cookies hold sign-in information. History and bookmarks (which share one file in Firefox), form data and passwords are not touched. Firefox must be closed.
rules-privacy-firefox-cookies-benefit = Removes the stored cookies of the chosen profiles; the space freed is small.

rules-downloads-old-title = Old downloads
rules-downloads-old-description = Files in your Downloads folder that have not changed for 90 days. These are your own files: anything you did not save elsewhere is lost once the Recycle Bin is emptied. Look at each one before you select it.
rules-downloads-old-benefit = Frees their space once the Recycle Bin is emptied; until then you can restore them from the Recycle Bin.

rules-dev-build-folders-dotnet-title = .NET build output
rules-dev-build-folders-dotnet-description = bin and obj folders next to a .csproj project file. A build recreates them; you lose built programs you did not keep elsewhere.
rules-dev-build-folders-dotnet-benefit = Frees the space of the build output until the next build.

rules-dev-build-folders-node-title = Node.js packages
rules-dev-build-folders-node-description = node_modules folders next to a package.json file. Installing the project's packages again recreates them; some installed apps need their own node_modules, so those under program folders are never proposed.
rules-dev-build-folders-node-benefit = Frees the space of the installed packages until they are installed again.

rules-dev-build-folders-target-title = Rust and Maven build output
rules-dev-build-folders-target-description = target folders next to a Cargo.toml or pom.xml file. A build recreates them; you lose built programs you did not keep elsewhere, and the next build takes longer.
rules-dev-build-folders-target-benefit = Frees the space of the build output until the next build.

rules-dev-build-folders-gradle-title = Gradle build output
rules-dev-build-folders-gradle-description = build folders next to a build.gradle or build.gradle.kts file. A build recreates them; you lose built programs you did not keep elsewhere.
rules-dev-build-folders-gradle-benefit = Frees the space of the build output until the next build.

rules-win-recycle-bin-title = Recycle Bin
rules-win-recycle-bin-description = Files you deleted that Windows still keeps so you can restore them. Emptying the Recycle Bin deletes them for good. This version only reports its size.
rules-win-recycle-bin-benefit = Shows how much space the Recycle Bin holds on each drive.

rules-win-installer-cache-title = Windows Installer cache
rules-win-installer-cache-description = Copies of installers and patches Windows needs to repair, update or remove programs. Microsoft says this cache should not be deleted: missing files can force a rebuild of Windows. Candor only reports its size.
rules-win-installer-cache-benefit = Explains where the space goes; nothing is removed.

rules-win-page-file-title = Page file
rules-win-page-file-description = The page file extends memory and holds crash dumps. Turning it off can make programs freeze or crash when memory runs out, so Candor never suggests it. Candor only explains its size.
rules-win-page-file-benefit = Explains where the space goes; nothing is removed.

rules-dev-nuget-cache-title = NuGet package cache
rules-dev-nuget-cache-description = Packages NuGet downloaded for .NET projects. Clearing them makes the next restore download them again. Candor only reports its size in this version.
rules-dev-nuget-cache-benefit = Shows the space you could free with: dotnet nuget locals all --clear

rules-dev-npm-cache-title = npm cache
rules-dev-npm-cache-description = Packages npm downloaded. Clearing them makes the next install download them again. Candor only reports its size in this version.
rules-dev-npm-cache-benefit = Shows the space you could free with: npm cache clean --force

rules-dev-pip-cache-title = pip cache
rules-dev-pip-cache-description = Python packages pip downloaded or built. Clearing them makes the next install download or build them again. Candor only reports its size in this version.
rules-dev-pip-cache-benefit = Shows the space you could free with: pip cache purge

rules-dev-dart-pub-cache-title = Dart and Flutter package cache
rules-dev-dart-pub-cache-description = Packages the Dart pub tool downloaded. Clearing them makes every project download its packages again. Candor only reports its size in this version.
rules-dev-dart-pub-cache-benefit = Shows the space you could free with: dart pub cache clean

rules-dev-docker-title = Docker data
rules-dev-docker-description = Stopped containers, unused images and build cache kept by Docker. Pruning them removes containers you may still want to start again; named volumes hold data and are never pruned. Candor only reports this item in this version.
rules-dev-docker-benefit = Docker itself shows the reclaimable space with: docker system df

rules-dev-android-sdk-title = Android SDK
rules-dev-android-sdk-description = Android SDK packages and emulator images. Removing a package or virtual device breaks projects or emulators that use it until you install it again. Candor only reports its size in this version.
rules-dev-android-sdk-benefit = Shows the space you could free with sdkmanager --uninstall or avdmanager delete avd.

rules-dev-maven-repository-title = Maven local repository
rules-dev-maven-repository-description = Libraries Maven downloaded for Java projects. Removing them makes the next build download them again. Candor only reports its size in this version.
rules-dev-maven-repository-benefit = Shows the space the local repository takes.

rules-dev-gradle-caches-title = Gradle caches
rules-dev-gradle-caches-description = Libraries and build data Gradle keeps. Gradle cleans this folder itself when its daemon stops. Candor only reports its size.
rules-dev-gradle-caches-benefit = Shows the space the Gradle caches take.

rules-dev-cargo-cache-title = Cargo registry cache
rules-dev-cargo-cache-description = Crates Cargo downloaded for Rust projects. Cargo 1.88 and later cleans old downloads itself. Candor only reports its size.
rules-dev-cargo-cache-benefit = Shows the space the Cargo registry cache takes.

rules-win-component-store-title = Windows component store (WinSxS)
rules-win-component-store-description = Older versions of Windows components that updates replaced. After the cleanup you cannot uninstall the updates that are already installed. Runs Windows' own DISM tool with administrator rights; Candor never deletes WinSxS files itself.
rules-win-component-store-benefit = Frees the space DISM reports as reclaimable in its analysis.

rules-win-delivery-optimization-title = Delivery Optimization cache
rules-win-delivery-optimization-description = Update files Windows keeps to share with other PCs. Other PCs on your network cannot download updates from this PC until it caches them again; pinned files are kept. Windows says the deletion cannot be undone. Runs with administrator rights.
rules-win-delivery-optimization-benefit = Frees the space of the cached update files.

rules-win-hibernation-title = Hibernation file
rules-win-hibernation-description = Turns hibernation off, which deletes the hibernation file. You lose Hibernate and Fast Startup until you turn it on again with powercfg /hibernate on. Runs with administrator rights.
rules-win-hibernation-benefit = Frees the space of the hibernation file, which is a large share of your memory size.

rules-win-shadow-storage-title = Shadow copy storage
rules-win-shadow-storage-description = Limits the space restore points and previous file versions may use on drive C: to 10 percent. Windows may delete older restore points and previous versions to fit, and you cannot get them back. Runs with administrator rights.
rules-win-shadow-storage-benefit = Frees the space of the restore points Windows removes to fit the new limit.

rules-win-cleanmgr-update-cleanup-title = Disk Cleanup: Update Cleanup
rules-win-cleanmgr-update-cleanup-description = Windows Update files that newer updates replaced. You may no longer be able to uninstall some installed updates. Runs Windows' own Disk Cleanup with only this handler selected, with administrator rights.
rules-win-cleanmgr-update-cleanup-benefit = Frees the space Disk Cleanup reports for this handler.

rules-win-cleanmgr-delivery-optimization-files-title = Disk Cleanup: Delivery Optimization Files
rules-win-cleanmgr-delivery-optimization-files-description = Update files Windows keeps to share with other PCs. Other PCs on your network cannot get updates from this PC until it caches them again. Runs Windows' own Disk Cleanup with only this handler selected, with administrator rights.
rules-win-cleanmgr-delivery-optimization-files-benefit = Frees the space Disk Cleanup reports for this handler.

rules-win-cleanmgr-thumbnail-cache-title = Disk Cleanup: Thumbnail Cache
rules-win-cleanmgr-thumbnail-cache-description = Small preview pictures File Explorer shows for files. Explorer recreates them as you browse, so folders may show previews more slowly for a while. Runs Windows' own Disk Cleanup with only this handler selected, with administrator rights.
rules-win-cleanmgr-thumbnail-cache-benefit = Frees the space Disk Cleanup reports for this handler.

rules-win-cleanmgr-windows-error-reporting-title = Disk Cleanup: Windows Error Reporting Files
rules-win-cleanmgr-windows-error-reporting-description = Error reports Windows kept about program and system problems. You lose the evidence a support team could use to find the cause. Runs Windows' own Disk Cleanup with only this handler selected, with administrator rights.
rules-win-cleanmgr-windows-error-reporting-benefit = Frees the space Disk Cleanup reports for this handler.

rules-win-cleanmgr-system-error-dumps-title = Disk Cleanup: System error dump files
rules-win-cleanmgr-system-error-dumps-description = Memory dumps Windows wrote when the system crashed. You lose the evidence a support team would need to find the cause of those crashes. Runs Windows' own Disk Cleanup with only this handler selected, with administrator rights.
rules-win-cleanmgr-system-error-dumps-benefit = Frees the space Disk Cleanup reports for this handler.

rules-win-cleanmgr-previous-installations-title = Disk Cleanup: Previous Installations
rules-win-cleanmgr-previous-installations-description = Files of a previous Windows version kept after an upgrade. You can no longer go back to that Windows version. Runs Windows' own Disk Cleanup with only this handler selected, with administrator rights.
rules-win-cleanmgr-previous-installations-benefit = Frees the space Disk Cleanup reports for this handler.

rules-win-cleanmgr-d3d-shader-cache-title = Disk Cleanup: D3D Shader Cache
rules-win-cleanmgr-d3d-shader-cache-description = Graphics shader programs Windows kept so games and apps start faster. They are rebuilt when needed, so the next start may be slower. Runs Windows' own Disk Cleanup with only this handler selected, with administrator rights.
rules-win-cleanmgr-d3d-shader-cache-benefit = Frees the space Disk Cleanup reports for this handler.
