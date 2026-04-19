<?php

namespace Plugins\ldap;

use Typemill\Plugin;
use Typemill\Models\User;
use Typemill\Models\Settings;
use Typemill\Events\OnUserAuthenticate;

class ldap extends Plugin
{
    protected $error;

    public static function setPremiumLicence()
    {
        return 'BUSINESS';
    }

    public static function getSubscribedEvents()
    {
        return [
            'onUserAuthenticate' => 'handleLdapAuth'
        ];
    }

    public function handleLdapAuth(OnUserAuthenticate $event)
    {
        # authenticated = true/false > 
        # final = true/null > to stop authentication flow
        # message = string

        $settings       = $this->getPluginSettings();
        $data           = $event->getData();
        $username       = $data['username'] ?? null;
        $password       = $data['password'] ?? null;
        $ldap_only      = $settings['ldap_only'] ?? null;
        $host           = $settings['host'] ?? null;
        $port           = $settings['port'] ?? null;
        $base_dn        = $settings['base_dn'] ?? null;
        $bind_dn        = $settings['bind_dn'] ?? null;
        $user_filter    = $settings['user_filter'] ?? null;
        $returnData     = [ 'authenticated' => false ];

        # check if final
        if($ldap_only === true)
        {
            # only if final is set, the auth process will stop with ldap
            $returnData['final'] = true;
        }

        if(!$username || !$password)
        {
            $returnData['message'] = "LDAP: username or password missing in input";

            $event->setData($returnData);

            return;
        }

        $connection = ldap_connect($host, $port);

        if (!$connection)
        {
            $returnData['message'] = "LDAP: could not create connection";
            
            $event->setData($returnData);
            
            return;        
        }

        ldap_set_option($connection, LDAP_OPT_PROTOCOL_VERSION, 3);
        ldap_set_option($connection, LDAP_OPT_REFERRALS, 0);

        if (!empty($settings['starttls']))
        {
            if (!ldap_start_tls($connection))
            {
                $returnData['message'] = "LDAP STARTTLS failed: "  . ldap_error($connection);

                $event->setData($returnData);

                return;
            }
        }

        # Bind (service account)
        $settingsModel = new Settings();
        $ldapPassword  = $settingsModel->getSecret('bind_password', 'plugins', 'ldap');

        if (!$ldapPassword)
        {
            $returnData['message'] = "LDAP: missing bind password secret";

            $event->setData($returnData);

            return;            
        }

        if (!ldap_bind($connection, $bind_dn, $ldapPassword))
        {
            $returnData['message'] = "LDAP bind failed: "  . ldap_error($connection);

            $event->setData($returnData);

            return;
        }

        # Build filter
        $filter = str_replace(
            '{username}',
            ldap_escape($username, '', LDAP_ESCAPE_FILTER),
            $user_filter
        );

        # Search
        $search = ldap_search($connection, $base_dn, $filter);

        if (!$search)
        {
            $returnData['message'] = "LDAP search failed: "  . ldap_error($connection);

            $event->setData($returnData);

            return;        
        }

        $entries = ldap_get_entries($connection, $search);

        if($entries['count'] === 0)
        {
            $returnData['message'] = "LDAP: No user found";

            $event->setData($returnData);
        
            return;
        }

        $userDn = isset($entries[0]['dn']) ? $entries[0]['dn'] : false;
        if(!$userDn)
        {
            $returnData['message'] = "LDAP: 'dn' entry in search results missing";

            $event->setData($returnData);

            return;        
        }

        # real authentication
        if(!@ldap_bind($connection, $userDn, $password))
        {
            $returnData['message'] = "LDAP: Authentication of user failed.";

            $event->setData($returnData);

            return;
        }

        # SUCCESS → sync user
        $userdata = $this->syncUser($entries[0], $settings);

        if(!$userdata)
        {
            $returnData['message'] = "LDAP: Sync with local users failed: " . $this->error;

            $event->setData($returnData);

            return;
        }

        # IMPORTANT: mutate existing payload, do not overwrite blindly
        $returnData['authenticated'] = true;
        $returnData['username']      = $userdata['username'];

        $event->setData($returnData);
    }

    private function syncUser($ldapEntry, $settings)
    {
        $userModel = new User();

        $usernameAttr   = $settings['username_attribute'] ?? 'uid';
        $emailAttr      = $settings['email_attribute'] ?? 'mail';
        $username       = $ldapEntry[$usernameAttr][0] ?? null;
        $email          = $ldapEntry[$emailAttr][0] ?? '';

        if(!$username)
        {
            $this->error = "username in ldap entry missing.";

            return false;
        }

        if(!$userModel->setUser($username))
        {
            if(empty($settings['auto_create']))
            {
                $this->error = "No user for ldap-username found in Typemill.";
                
                return false;
            }

            $userModel->createUser([
                'username' => $username,
                'email'    => $email,
                'password' => bin2hex(random_bytes(16)),
                'userrole' => $settings['default_role'] ?? 'member'
            ]);

            $userModel->setUser($username);
        }

        return $userModel->getUserData();
    }
}