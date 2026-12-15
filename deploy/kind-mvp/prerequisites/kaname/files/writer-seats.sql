-- Install the three ordinary role-policy writers under the migration owner.
BEGIN;
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_group_create_install_v1('kaname_runtime'::regrole, 'kaname_role_writer'::regrole);
SELECT kaname.authority_account_create_install_v1('kaname_runtime'::regrole, 'kaname_role_writer'::regrole);
COMMIT;

SELECT kaname.authority_metadata_user_install_v1('kaname_runtime'::regrole, 'kaname_role_writer'::regrole, true);
