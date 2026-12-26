// Package commands holds the tidepool CLI commands, one file per command.
package commands

import (
	"context"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/mitchellh/cli"
)

// Commands returns the factory for every tidepool command, keyed by its
// space-separated name.
func Commands(_ context.Context, meta command.Meta) map[string]cli.CommandFactory {
	api := func() apiCommand { return apiCommand{Meta: meta} }
	return map[string]cli.CommandFactory{
		"server": func() (cli.Command, error) {
			return &ServerCommand{Meta: meta}, nil
		},
		"agent": func() (cli.Command, error) {
			return &AgentCommand{Meta: meta}, nil
		},
		"agent enroll": func() (cli.Command, error) {
			return &AgentEnrollCommand{AgentCommand: AgentCommand{Meta: meta}}, nil
		},
		"login": func() (cli.Command, error) {
			return &LoginCommand{apiCommand: api()}, nil
		},
		"logout": func() (cli.Command, error) {
			return &LogoutCommand{apiCommand: api()}, nil
		},
		"mosh-attach": func() (cli.Command, error) {
			return &MoshAttachCommand{Meta: meta}, nil
		},
		"dotfiles run": func() (cli.Command, error) {
			return &DotfilesRunCommand{apiCommand: api()}, nil
		},
		"home apply": func() (cli.Command, error) {
			return &HomeApplyCommand{apiCommand: api()}, nil
		},
		"home-write": func() (cli.Command, error) {
			return &HomeWriteCommand{Meta: meta}, nil
		},
		"container-socket": func() (cli.Command, error) {
			return &ContainerSocketCommand{Meta: meta}, nil
		},
		"guest-kill": func() (cli.Command, error) {
			return &GuestKillCommand{Meta: meta}, nil
		},
		"session-record": func() (cli.Command, error) {
			return &SessionRecordCommand{Meta: meta}, nil
		},
		"job-run": func() (cli.Command, error) {
			return &JobRunCommand{Meta: meta}, nil
		},
		"home-sync": func() (cli.Command, error) {
			return &HomeSyncCommand{Meta: meta}, nil
		},
		"version": func() (cli.Command, error) {
			return &command.VersionCommand{Meta: meta}, nil
		},
		"create": func() (cli.Command, error) {
			return &CreateCommand{apiCommand: api()}, nil
		},
		"list": func() (cli.Command, error) {
			return &ListCommand{apiCommand: api()}, nil
		},
		"run": func() (cli.Command, error) {
			return &RunCommand{apiCommand: api()}, nil
		},
		"jobs logs": func() (cli.Command, error) {
			return &JobsLogsCommand{apiCommand: api()}, nil
		},
		"jobs list": func() (cli.Command, error) {
			return &JobsListCommand{apiCommand: api()}, nil
		},
		"jobs show": func() (cli.Command, error) {
			return &JobsShowCommand{apiCommand: api()}, nil
		},
		"jobs cancel": func() (cli.Command, error) {
			return &JobsCancelCommand{apiCommand: api()}, nil
		},
		"jobs download": func() (cli.Command, error) {
			return &JobsDownloadCommand{apiCommand: api()}, nil
		},
		"info": func() (cli.Command, error) {
			return &InfoCommand{apiCommand: api()}, nil
		},
		"start": func() (cli.Command, error) {
			return &StartCommand{apiCommand: api()}, nil
		},
		"stop": func() (cli.Command, error) {
			return &StopCommand{apiCommand: api()}, nil
		},
		"pause": func() (cli.Command, error) {
			return &PauseCommand{apiCommand: api()}, nil
		},
		"resume": func() (cli.Command, error) {
			return &ResumeCommand{apiCommand: api()}, nil
		},
		"extend": func() (cli.Command, error) {
			return &ExtendCommand{apiCommand: api()}, nil
		},
		"terminate": func() (cli.Command, error) {
			return &TerminateCommand{apiCommand: api()}, nil
		},
		"sharing add": func() (cli.Command, error) {
			return &ShareCommand{apiCommand: api()}, nil
		},
		"sharing remove": func() (cli.Command, error) {
			return &UnshareCommand{apiCommand: api()}, nil
		},
		"sharing list": func() (cli.Command, error) {
			return &SharingListCommand{apiCommand: api()}, nil
		},
		"ssh-config": func() (cli.Command, error) {
			return &SSHConfigCommand{apiCommand: api()}, nil
		},
		"ssh-cert": func() (cli.Command, error) {
			return &SSHCertCommand{apiCommand: api()}, nil
		},
		"sessions join": func() (cli.Command, error) {
			return &SessionsJoinCommand{apiCommand: api()}, nil
		},
		"connect": func() (cli.Command, error) {
			return &ConnectCommand{apiCommand: api()}, nil
		},
		"host-keys list": func() (cli.Command, error) {
			return &HostKeysListCommand{apiCommand: api()}, nil
		},
		"host-keys pin": func() (cli.Command, error) {
			return &HostKeysPinCommand{apiCommand: api()}, nil
		},
		"host-keys accept": func() (cli.Command, error) {
			return &HostKeysAcceptCommand{apiCommand: api()}, nil
		},
		"host-keys dismiss": func() (cli.Command, error) {
			return &HostKeysDismissCommand{apiCommand: api()}, nil
		},
		"keys activate": func() (cli.Command, error) {
			return &KeysActivateCommand{apiCommand: api()}, nil
		},
		"keys retire-old": func() (cli.Command, error) {
			return &KeysRetireCommand{apiCommand: api()}, nil
		},
		"keys list": func() (cli.Command, error) {
			return &KeysListCommand{apiCommand: api()}, nil
		},
		"keys rotate": func() (cli.Command, error) {
			return &KeysRotateCommand{apiCommand: api()}, nil
		},
		"ssh-keys add": func() (cli.Command, error) {
			return &SSHKeysAddCommand{sshKeysCommand: sshKeysCommand{apiCommand: api()}}, nil
		},
		"ssh-keys rm": func() (cli.Command, error) {
			return &SSHKeysRmCommand{sshKeysCommand: sshKeysCommand{apiCommand: api()}}, nil
		},
		"ssh-keys list": func() (cli.Command, error) {
			return &SSHKeysListCommand{apiCommand: api()}, nil
		},
		"tokens list": func() (cli.Command, error) {
			return &TokensListCommand{apiCommand: api()}, nil
		},
		"tokens revoke": func() (cli.Command, error) {
			return &TokensRevokeCommand{apiCommand: api()}, nil
		},
		"quotas show": func() (cli.Command, error) {
			return &QuotasShowCommand{apiCommand: api()}, nil
		},
		"pools list": func() (cli.Command, error) {
			return &PoolsListCommand{apiCommand: api()}, nil
		},
		"preview add": func() (cli.Command, error) {
			return &PreviewAddCommand{apiCommand: api()}, nil
		},
		"preview list": func() (cli.Command, error) {
			return &PreviewListCommand{apiCommand: api()}, nil
		},
		"preview rm": func() (cli.Command, error) {
			return &PreviewRmCommand{apiCommand: api()}, nil
		},
		"forward": func() (cli.Command, error) {
			return &ForwardCommand{apiCommand: api()}, nil
		},
		"volumes list": func() (cli.Command, error) {
			return &VolumesListCommand{apiCommand: api()}, nil
		},
		"volumes attach": func() (cli.Command, error) {
			return &VolumesAttachCommand{apiCommand: api()}, nil
		},
		"volumes release": func() (cli.Command, error) {
			return &VolumesReleaseCommand{apiCommand: api()}, nil
		},
		"volumes grow": func() (cli.Command, error) {
			return &VolumesGrowCommand{apiCommand: api()}, nil
		},
		"volumes snapshot": func() (cli.Command, error) {
			return &VolumesSnapshotCommand{apiCommand: api()}, nil
		},
		"volumes destroy": func() (cli.Command, error) {
			return &VolumesDestroyCommand{apiCommand: api()}, nil
		},
		"volumes transfer": func() (cli.Command, error) {
			return &VolumesTransferCommand{apiCommand: api()}, nil
		},
		"home snapshot": func() (cli.Command, error) {
			return &HomeSnapshotCommand{apiCommand: api()}, nil
		},
		"snapshots list": func() (cli.Command, error) {
			return &SnapshotsListCommand{apiCommand: api()}, nil
		},
		"snapshots delete": func() (cli.Command, error) {
			return &SnapshotsDeleteCommand{apiCommand: api()}, nil
		},
		"snapshots restore": func() (cli.Command, error) {
			return &SnapshotsRestoreCommand{apiCommand: api()}, nil
		},
		"recordings list": func() (cli.Command, error) {
			return &RecordingsListCommand{apiCommand: api()}, nil
		},
		"recordings rehydrate": func() (cli.Command, error) {
			return &RecordingsRehydrateCommand{apiCommand: api()}, nil
		},
		"recordings download": func() (cli.Command, error) {
			return &RecordingsDownloadCommand{apiCommand: api()}, nil
		},
		"recordings play": func() (cli.Command, error) {
			return &RecordingsPlayCommand{apiCommand: api()}, nil
		},
		"recordings hold": func() (cli.Command, error) {
			return &RecordingsHoldCommand{apiCommand: api()}, nil
		},
		"recordings release": func() (cli.Command, error) {
			return &RecordingsReleaseCommand{apiCommand: api()}, nil
		},
		"recordings export": func() (cli.Command, error) {
			return &RecordingsExportCommand{apiCommand: api()}, nil
		},
		"recordings verify": func() (cli.Command, error) {
			return &RecordingsVerifyCommand{apiCommand: api()}, nil
		},
		"quotas list": func() (cli.Command, error) {
			return &QuotasListCommand{apiCommand: api()}, nil
		},
		"quotas settings": func() (cli.Command, error) {
			return &QuotasSettingsCommand{apiCommand: api()}, nil
		},
		"quotas set": func() (cli.Command, error) {
			return &QuotasSetCommand{apiCommand: api()}, nil
		},
		"quotas clear": func() (cli.Command, error) {
			return &QuotasClearCommand{apiCommand: api()}, nil
		},
		"groups list": func() (cli.Command, error) {
			return &GroupsListCommand{apiCommand: api()}, nil
		},
		"groups show": func() (cli.Command, error) {
			return &GroupsShowCommand{apiCommand: api()}, nil
		},
		"groups create": func() (cli.Command, error) {
			return &GroupsCreateCommand{apiCommand: api()}, nil
		},
		"groups edit": func() (cli.Command, error) {
			return &GroupsEditCommand{apiCommand: api()}, nil
		},
		"groups delete": func() (cli.Command, error) {
			return &GroupsDeleteCommand{apiCommand: api()}, nil
		},
		"groups add-member": func() (cli.Command, error) {
			return &GroupsAddMemberCommand{apiCommand: api()}, nil
		},
		"groups remove-member": func() (cli.Command, error) {
			return &GroupsRemoveMemberCommand{apiCommand: api()}, nil
		},
		"groups link-proxy": func() (cli.Command, error) {
			return &GroupsLinkProxyCommand{apiCommand: api()}, nil
		},
		"users offboard-date": func() (cli.Command, error) {
			return &UsersOffboardDateCommand{apiCommand: api()}, nil
		},
		"users hold": func() (cli.Command, error) {
			return &UsersHoldCommand{apiCommand: api()}, nil
		},
		"users release": func() (cli.Command, error) {
			return &UsersReleaseCommand{apiCommand: api()}, nil
		},
		"home-credentials list": func() (cli.Command, error) {
			return &HomeCredentialsListCommand{apiCommand: api()}, nil
		},
		"home-credentials set": func() (cli.Command, error) {
			return &HomeCredentialsSetCommand{apiCommand: api()}, nil
		},
		"home-credentials remove": func() (cli.Command, error) {
			return &HomeCredentialsRemoveCommand{apiCommand: api()}, nil
		},
		"permission-sets list": func() (cli.Command, error) {
			return &PermissionSetsListCommand{apiCommand: api()}, nil
		},
		"permission-sets show": func() (cli.Command, error) {
			return &PermissionSetsShowCommand{apiCommand: api()}, nil
		},
		"permission-sets create": func() (cli.Command, error) {
			return &PermissionSetsCreateCommand{apiCommand: api()}, nil
		},
		"permission-sets edit": func() (cli.Command, error) {
			return &PermissionSetsEditCommand{apiCommand: api()}, nil
		},
		"permission-sets delete": func() (cli.Command, error) {
			return &PermissionSetsDeleteCommand{apiCommand: api()}, nil
		},
		"permission-sets grant": func() (cli.Command, error) {
			return &PermissionSetsGrantCommand{apiCommand: api()}, nil
		},
		"permission-sets revoke": func() (cli.Command, error) {
			return &PermissionSetsRevokeCommand{apiCommand: api()}, nil
		},
		"hosts list": func() (cli.Command, error) {
			return &HostsListCommand{apiCommand: api()}, nil
		},
		"hosts show": func() (cli.Command, error) {
			return &HostsShowCommand{apiCommand: api()}, nil
		},
		"hosts add": func() (cli.Command, error) {
			return &HostsAddCommand{apiCommand: api()}, nil
		},
		"hosts labels": func() (cli.Command, error) {
			return &HostsLabelsCommand{apiCommand: api()}, nil
		},
		"hosts edit": func() (cli.Command, error) {
			return &HostsEditCommand{apiCommand: api()}, nil
		},
		"hosts confirm-gateway-only": func() (cli.Command, error) {
			return &HostsConfirmCommand{apiCommand: api()}, nil
		},
		"hosts deregister": func() (cli.Command, error) {
			return &HostsDeregisterCommand{apiCommand: api()}, nil
		},
		"hosts enroll-token": func() (cli.Command, error) {
			return &HostsEnrollTokenCommand{apiCommand: api()}, nil
		},
		"hosts revoke-token": func() (cli.Command, error) {
			return &HostsRevokeTokenCommand{apiCommand: api()}, nil
		},
		"hosts tokens": func() (cli.Command, error) {
			return &HostsTokensCommand{apiCommand: api()}, nil
		},
		"access request": func() (cli.Command, error) {
			return &AccessRequestCommand{apiCommand: api()}, nil
		},
		"access list": func() (cli.Command, error) {
			return &AccessListCommand{apiCommand: api()}, nil
		},
		"access show": func() (cli.Command, error) {
			return &AccessShowCommand{apiCommand: api()}, nil
		},
		"access approve": func() (cli.Command, error) {
			return &AccessApproveCommand{apiCommand: api()}, nil
		},
		"access deny": func() (cli.Command, error) {
			return &AccessDenyCommand{apiCommand: api()}, nil
		},
		"access cancel": func() (cli.Command, error) {
			return &AccessCancelCommand{apiCommand: api()}, nil
		},
		"access grants": func() (cli.Command, error) {
			return &AccessGrantsCommand{apiCommand: api()}, nil
		},
		"access revoke": func() (cli.Command, error) {
			return &AccessRevokeCommand{apiCommand: api()}, nil
		},
		"access complete-review": func() (cli.Command, error) {
			return &AccessCompleteReviewCommand{apiCommand: api()}, nil
		},
		"access show-review": func() (cli.Command, error) {
			return &AccessShowReviewCommand{apiCommand: api()}, nil
		},
		"access reviews": func() (cli.Command, error) {
			return &AccessReviewsCommand{apiCommand: api()}, nil
		},
		"breakglass": func() (cli.Command, error) {
			return &BreakglassCommand{apiCommand: api()}, nil
		},
		"host-profiles list": func() (cli.Command, error) {
			return &HostProfilesListCommand{apiCommand: api()}, nil
		},
		"host-profiles show": func() (cli.Command, error) {
			return &HostProfilesShowCommand{apiCommand: api()}, nil
		},
		"host-profiles create": func() (cli.Command, error) {
			return &HostProfilesCreateCommand{apiCommand: api()}, nil
		},
		"host-profiles publish": func() (cli.Command, error) {
			return &HostProfilesPublishCommand{apiCommand: api()}, nil
		},
		"host-profiles edit": func() (cli.Command, error) {
			return &HostProfilesEditCommand{apiCommand: api()}, nil
		},
		"host-profiles versions": func() (cli.Command, error) {
			return &HostProfilesVersionsCommand{apiCommand: api()}, nil
		},
		"host-profiles delete": func() (cli.Command, error) {
			return &HostProfilesDeleteCommand{apiCommand: api()}, nil
		},
		"templates list": func() (cli.Command, error) {
			return &TemplatesListCommand{apiCommand: api()}, nil
		},
		"templates show": func() (cli.Command, error) {
			return &TemplatesShowCommand{apiCommand: api()}, nil
		},
		"templates create": func() (cli.Command, error) {
			return &TemplatesCreateCommand{apiCommand: api()}, nil
		},
		"templates publish": func() (cli.Command, error) {
			return &TemplatesPublishCommand{apiCommand: api()}, nil
		},
		"templates edit": func() (cli.Command, error) {
			return &TemplatesEditCommand{apiCommand: api()}, nil
		},
		"templates versions": func() (cli.Command, error) {
			return &TemplatesVersionsCommand{apiCommand: api()}, nil
		},
		"templates delete": func() (cli.Command, error) {
			return &TemplatesDeleteCommand{apiCommand: api()}, nil
		},
		"providers list": func() (cli.Command, error) {
			return &ProvidersListCommand{apiCommand: api()}, nil
		},
		"providers show": func() (cli.Command, error) {
			return &ProvidersShowCommand{apiCommand: api()}, nil
		},
		"providers create": func() (cli.Command, error) {
			return &ProvidersCreateCommand{apiCommand: api()}, nil
		},
		"providers edit": func() (cli.Command, error) {
			return &ProvidersEditCommand{apiCommand: api()}, nil
		},
		"providers delete": func() (cli.Command, error) {
			return &ProvidersDeleteCommand{apiCommand: api()}, nil
		},
		"providers scripts": func() (cli.Command, error) {
			return &ProvidersScriptsCommand{apiCommand: api()}, nil
		},
		"providers modules": func() (cli.Command, error) {
			return &ProvidersModulesCommand{apiCommand: api()}, nil
		},
		"secret-stores list": func() (cli.Command, error) {
			return &SecretStoresListCommand{apiCommand: api()}, nil
		},
		"secret-stores show": func() (cli.Command, error) {
			return &SecretStoresShowCommand{apiCommand: api()}, nil
		},
		"secret-stores create": func() (cli.Command, error) {
			return &SecretStoresCreateCommand{apiCommand: api()}, nil
		},
		"secret-stores edit": func() (cli.Command, error) {
			return &SecretStoresEditCommand{apiCommand: api()}, nil
		},
		"secret-stores delete": func() (cli.Command, error) {
			return &SecretStoresDeleteCommand{apiCommand: api()}, nil
		},
		"secrets list": func() (cli.Command, error) {
			return &SecretsListCommand{apiCommand: api()}, nil
		},
		"secrets refresh": func() (cli.Command, error) {
			return &SecretsRefreshCommand{apiCommand: api()}, nil
		},
	}
}
