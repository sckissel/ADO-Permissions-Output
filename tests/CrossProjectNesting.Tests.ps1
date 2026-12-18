<#
    Issue #9: a collection group such as Project Collection Valid Users contains every project's
    Project Valid Users group, so expanding it copied every project's members into each file.
    ProjA gets the collection group via its scoped group list, standing in for the ACL harvest.
#>

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\SecurityHelper.psm1') -Force
    Import-Module (Join-Path $PSScriptRoot '..\ProjectAndGroup.psm1') -Force

    $global:XProjFx = @{
        ProjAId   = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
        ProjBId   = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'
        # A project that shares the organization's name.
        OrgProjId = 'cccccccc-cccc-cccc-cccc-cccccccccccc'
    }

    function global:Invoke-XProjReport {
        param([string]$OutRoot)
        $secDir = Join-Path $OutRoot 'Security'
        New-Item -ItemType Directory -Path $secDir -Force | Out-Null
        $sep = [IO.Path]::DirectorySeparatorChar
        $userParams = [PSCustomObject]@{ HTTP_preFix = 'https'; SecurityDir = "Security$sep" }
        Get-GroupMembershipReport -userParams $userParams -outFile 'Membership.json' `
            -getAllProjects 'True' -dirRoot "$OutRoot$sep" -PAT 'dummy-pat' `
            -VSTSMasterAcct 'testorg' -projectName 'ProjA' `
            -recurseAADGroups $true -OutputFormat 'JSON' | Out-Null
        return $secDir
    }

    function global:Get-XProjRows {
        param([string]$SecurityDir, [string]$Project)
        $rows = @()
        foreach ($f in (Get-ChildItem -Path $SecurityDir -Filter "$($Project)_*Membership.json")) {
            $obj = ConvertFrom-Json -InputObject (Get-Content -Raw $f.FullName)
            $rows += @($obj)
        }
        return $rows
    }
}

AfterAll {
    Remove-Item Function:\Invoke-XProjReport -ErrorAction SilentlyContinue
    Remove-Item Function:\Get-XProjRows -ErrorAction SilentlyContinue
    Remove-Variable -Name XProjFx -Scope Global -ErrorAction SilentlyContinue
}

Describe 'Nested groups owned by another project are not expanded (issue #9)' {

    BeforeAll {
        Mock -ModuleName ProjectAndGroup Invoke-AdoRestMethod {
            if ($ResponseHeaders) { $ResponseHeaders.Value = @{} }
            $fx = $global:XProjFx
            $collDomain = 'vstfs:///Framework/IdentityDomain/11111111-1111-1111-1111-111111111111'
            $groups = @{
                'vssgp.pcvu'   = [PSCustomObject]@{ descriptor = 'vssgp.pcvu';   displayName = 'Project Collection Valid Users'; principalName = '[testorg]\Project Collection Valid Users'; domain = $collDomain; origin = 'vsts'; originId = 'o-pcvu'; mailAddress = $null; subjectKind = 'group'; description = 'PCVU' }
                'vssgp.helper' = [PSCustomObject]@{ descriptor = 'vssgp.helper'; displayName = 'Org Helpers'; principalName = '[testorg]\Org Helpers'; domain = $collDomain; origin = 'vsts'; originId = 'o-helper'; mailAddress = $null; subjectKind = 'group'; description = 'Collection-scoped helper group' }
                'vssgp.pvuA'   = [PSCustomObject]@{ descriptor = 'vssgp.pvuA';   displayName = 'Project Valid Users'; principalName = '[ProjA]\Project Valid Users'; domain = "vstfs:///Classification/TeamProject/$($fx.ProjAId)"; origin = 'vsts'; originId = 'o-pvuA'; mailAddress = $null; subjectKind = 'group'; description = 'A valid users' }
                'vssgp.pvuB'   = [PSCustomObject]@{ descriptor = 'vssgp.pvuB';   displayName = 'Project Valid Users'; principalName = '[ProjB]\Project Valid Users'; domain = "vstfs:///Classification/TeamProject/$($fx.ProjBId)"; origin = 'vsts'; originId = 'o-pvuB'; mailAddress = $null; subjectKind = 'group'; description = 'B valid users' }
                'vssgp.readA'  = [PSCustomObject]@{ descriptor = 'vssgp.readA';  displayName = 'Readers'; principalName = '[ProjA]\Readers'; domain = "vstfs:///Classification/TeamProject/$($fx.ProjAId)"; origin = 'vsts'; originId = 'o-readA'; mailAddress = $null; subjectKind = 'group'; description = 'A readers' }
                'vssgp.contB'  = [PSCustomObject]@{ descriptor = 'vssgp.contB';  displayName = 'Contributors'; principalName = '[ProjB]\Contributors'; domain = "vstfs:///Classification/TeamProject/$($fx.ProjBId)"; origin = 'vsts'; originId = 'o-contB'; mailAddress = $null; subjectKind = 'group'; description = 'B contributors' }
                'vssgp.pvuOrg' = [PSCustomObject]@{ descriptor = 'vssgp.pvuOrg'; displayName = 'Project Valid Users'; principalName = '[testorg]\Project Valid Users'; domain = "vstfs:///Classification/TeamProject/$($fx.OrgProjId)"; origin = 'vsts'; originId = 'o-pvuOrg'; mailAddress = $null; subjectKind = 'group'; description = 'Org-named project valid users' }
            }
            $users = @{
                'aad.userA' = 'userA@testorg.example'
                'aad.userB' = 'userB@testorg.example'
                'aad.userC' = 'userC@testorg.example'
                'aad.userD' = 'userD@testorg.example'
                'aad.userE' = 'userE@testorg.example'
            }

            if ($Method -eq 'Post' -and $Uri -like '*subjectlookup*') {
                $map = [ordered]@{}
                foreach ($desc in @(($Body | ConvertFrom-Json).lookupKeys.descriptor)) {
                    if ($groups.ContainsKey($desc)) {
                        $g = $groups[$desc]
                        $map[$desc] = [PSCustomObject]@{ subjectKind = 'group'; displayName = $g.displayName; principalName = $g.principalName; originId = $g.originId; origin = 'vsts'; mailAddress = $null; domain = $g.domain }
                    }
                    elseif ($users.ContainsKey($desc)) {
                        $map[$desc] = [PSCustomObject]@{ subjectKind = 'user'; displayName = $desc; principalName = $users[$desc]; originId = "o-$desc"; origin = 'aad'; mailAddress = $users[$desc] }
                    }
                }
                return [PSCustomObject]@{ value = ([PSCustomObject]$map) }
            }

            if ($Uri -like '*direction=down*') {
                $descriptor = ($Uri -replace '.*Memberships/', '') -replace '\?.*', ''
                $down = @{
                    'vssgp.pcvu'   = @('vssgp.pvuA', 'vssgp.pvuB', 'vssgp.pvuOrg', 'vssgp.helper')
                    'vssgp.helper' = @('aad.userD')
                    'vssgp.pvuA'   = @('aad.userA')
                    'vssgp.pvuB'   = @('aad.userB')
                    'vssgp.pvuOrg' = @('aad.userC')
                    'vssgp.readA'  = @('vssgp.contB')
                    'vssgp.contB'  = @('aad.userE')
                }
                $val = if ($down.ContainsKey($descriptor)) { @($down[$descriptor] | ForEach-Object { [PSCustomObject]@{ memberDescriptor = $_ } }) } else { @() }
                return [PSCustomObject]@{ value = $val }
            }
            if ($Uri -like '*direction=up*') { return [PSCustomObject]@{ value = @() } }

            if ($Uri -like '*graph/descriptors/*') {
                $projId = ($Uri -replace '.*graph/descriptors/', '') -replace '\?.*', ''
                return [PSCustomObject]@{ value = "scope-$projId" }
            }
            if ($Uri -like '*scopeDescriptor=*') {
                # Stands in for the ACL harvest: ProjA holds an ACE for the collection group.
                if ($Uri -like "*scope-$($fx.ProjAId)*") { return [PSCustomObject]@{ value = @($groups['vssgp.pcvu']) } }
                return [PSCustomObject]@{ value = @() }
            }
            if ($Uri -like '*graph/users*') { return [PSCustomObject]@{ value = @() } }
            if ($Uri -like '*graph/groups*') {
                return [PSCustomObject]@{ value = @($groups['vssgp.pvuA'], $groups['vssgp.pvuB'], $groups['vssgp.pvuOrg'], $groups['vssgp.pcvu'], $groups['vssgp.helper'], $groups['vssgp.readA'], $groups['vssgp.contB']) }
            }
            if ($Uri -like '*/_apis/teams*') { return [PSCustomObject]@{ value = @() } }
            if ($Uri -like '*/_apis/projects*') {
                return [PSCustomObject]@{ value = @(
                    [PSCustomObject]@{ id = $fx.ProjAId;   Name = 'ProjA' }
                    [PSCustomObject]@{ id = $fx.ProjBId;   Name = 'ProjB' }
                    [PSCustomObject]@{ id = $fx.OrgProjId; Name = 'testorg' }
                ) }
            }
            if ($Uri -like '*userentitlements*') { return [PSCustomObject]@{ members = @(); continuationToken = $null } }
            if ($Uri -like '*securitynamespaces*') { return [PSCustomObject]@{ value = @() } }
            if ($Uri -like '*classificationnodes*') { return [PSCustomObject]@{ } }
            return [PSCustomObject]@{ value = @() }
        }

        $script:secDir = Invoke-XProjReport -OutRoot (Join-Path $TestDrive 'xproj')
        $script:rowsA = @(Get-XProjRows -SecurityDir $script:secDir -Project 'ProjA')
        $script:rowsB = @(Get-XProjRows -SecurityDir $script:secDir -Project 'ProjB')
    }

    It 'does not put another project''s members in this project''s file' {
        @($script:rowsA | Where-Object { $_.PrincipalName -eq 'userB@testorg.example' }).Count | Should -Be 0
    }

    It 'does not expand a project that shares the organization''s name' {
        @($script:rowsA | Where-Object { $_.PrincipalName -eq 'userC@testorg.example' }).Count | Should -Be 0
    }

    It 'still reports the nesting edge to the other project''s group' {
        @($script:rowsA | Where-Object { $_.GroupName -eq '[testorg]\Project Collection Valid Users' -and $_.PrincipalName -eq '[ProjB]\Project Valid Users' }).Count | Should -Be 1
    }

    It 'still expands collection-scoped nested groups' {
        @($script:rowsA | Where-Object { $_.GroupName -eq '[testorg]\Org Helpers' -and $_.PrincipalName -eq 'userD@testorg.example' }).Count | Should -Be 1
    }

    It 'still expands another project''s group nested directly in a project group, since that is a real grant' {
        @($script:rowsA | Where-Object { $_.GroupName -eq '[ProjB]\Contributors' -and $_.PrincipalName -eq 'userE@testorg.example' }).Count | Should -Be 1
    }

    It 'still reports each project''s own members in its own file' {
        @($script:rowsA | Where-Object { $_.PrincipalName -eq 'userA@testorg.example' }).Count | Should -BeGreaterThan 0
        @($script:rowsB | Where-Object { $_.PrincipalName -eq 'userB@testorg.example' }).Count | Should -BeGreaterThan 0
    }
}
