<?php

/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
 * Origin: os-hotspotpolicy (https://github.com/AbdelmonemAwad/os-hotspotpolicy). These lines bind
 * every copy of this file and every work made from it or from any part of it, whole or in excerpt:
 * a port, a translation into any human or programming language, a rewording, a restructuring or a
 * rewrite, and anything an automated system - a machine-learning model, a code or text generator -
 * produces with this file or any part of it as its input. Each such work keeps these lines and the
 * BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
 * rewording these lines, or presenting such a work without them, infringes the author's copyright.
 *
 * The page's API (Api/ServiceController and Api/SettingsController) and its index, run as OPNsense runs
 * them, with stand-ins for what they reach of OPNsense's MVC: ApiControllerBase and
 * ApiMutableModelControllerBase - the request, the grid's search, the rows' add and set, which here hand
 * back what they were given, the model and its save - IndexController's forms and view, configd (Backend)
 * and Config's lock.
 *
 * What is checked: the status script's answer passed on, and one that cannot be read or is no object
 * (an empty list among them) said; Apply in its order - the pipes, the filter, the cut - and nothing more
 * when the first step failed or did not answer; a filter reload that did not finish, a cut that was not done
 * or found the old rules still in pf: failed, and said, the cut made all the same; nothing for a GET; taking a
 * policy's pipes back with its id passed quoted, an id that is none refused without asking configd; Settings'
 * save taking the general section alone, whatever else is posted; a policy's dialog never writing its record
 * of its pipes - kept as Apply wrote it at a save, read under OPNsense's lock, empty for a new one; the grid's
 * fields; the page's forms and view.
 *
 *   php tools/test-mvc.php
 */

namespace OPNsense\Base {
    class Request
    {
        public $post = true;
        public $data = [];

        public function isPost()
        {
            return $this->post;
        }

        public function getPost($key = null)
        {
            return $key === null ? $this->data : ($this->data[$key] ?? null);
        }
    }

    class ApiControllerBase
    {
        public $request;

        public function __construct()
        {
            $this->request = new Request();
        }
    }

    class Node
    {
        public $pipes;

        public function __construct($pipes)
        {
            $this->pipes = $pipes;
        }
    }

    class Model
    {
        public $set = null;
        public $rows = [];

        public function setNodes($data)
        {
            $this->set = $data;
        }

        public function getNodeByReference($ref)
        {
            \OPNsense\Core\Config::$asked[] = 'read';
            $uuid = substr($ref, strlen('policies.policy.'));
            return isset($this->rows[$uuid]) ? new Node($this->rows[$uuid]) : null;
        }
    }

    class ApiMutableModelControllerBase extends ApiControllerBase
    {
        public $model;
        public $saved = false;

        public function __construct()
        {
            parent::__construct();
            $this->model = new Model();
        }

        protected function getModel()
        {
            return $this->model;
        }

        protected function validate()
        {
            return [];
        }

        protected function save($validate = false, $flush = false)
        {
            $this->saved = true;
            return ['result' => 'saved'];
        }

        public function searchBase($path, $fields = null, $sort = null)
        {
            return ['search', $path, $fields, $sort];
        }

        public function getBase($key, $path, $uuid = null)
        {
            return ['get', $key, $path, $uuid];
        }

        public function addBase($post, $path, $overlay = null)
        {
            return ['add', $post, $path, $overlay];
        }

        public function setBase($post, $path, $uuid, $overlay = null)
        {
            return ['set', $post, $path, $uuid, $overlay];
        }

        public function delBase($path, $uuid)
        {
            return ['del', $path, $uuid];
        }

        public function toggleBase($path, $uuid, $enabled = null)
        {
            return ['toggle', $path, $uuid, $enabled];
        }
    }

    class IndexController
    {
        public $view;

        public function __construct()
        {
            $this->view = new class {
                public $picked;

                public function pick($name)
                {
                    $this->picked = $name;
                }
            };
        }

        protected function getForm($name)
        {
            return 'form:' . $name;
        }
    }
}

namespace OPNsense\Core {
    class Backend
    {
        public static $answers = [];
        public static $asked = [];

        public function configdRun($event, $detach = false)
        {
            self::$asked[] = $event;
            return self::$answers[$event] ?? null;
        }

        public function configdpRun($event, $params = [], $detach = false)
        {
            foreach ($params as $param) {
                $event .= ' ' . escapeshellarg($param);
            }
            return $this->configdRun($event, $detach);
        }
    }

    class Config
    {
        public static $asked = [];

        public static function getInstance()
        {
            return new self();
        }

        public function lock($reload = true)
        {
            self::$asked[] = 'lock';
            return $this;
        }
    }
}

namespace {
    if (!function_exists('gettext')) {
        function gettext($text)
        {
            return $text;
        }
    }

    $root = dirname(__DIR__);
    require $root . '/src/opnsense/mvc/app/controllers/OPNsense/HotspotPolicy/Api/ServiceController.php';
    require $root . '/src/opnsense/mvc/app/controllers/OPNsense/HotspotPolicy/Api/SettingsController.php';
    require $root . '/src/opnsense/mvc/app/controllers/OPNsense/HotspotPolicy/IndexController.php';

    use OPNsense\Core\Backend;
    use OPNsense\Core\Config;
    use OPNsense\HotspotPolicy\Api\ServiceController;
    use OPNsense\HotspotPolicy\Api\SettingsController;
    use OPNsense\HotspotPolicy\IndexController;

    $failed = 0;
    $checks = 0;

    function check($ok, $what)
    {
        global $failed, $checks;
        $checks++;
        if (!$ok) {
            $failed++;
            echo "FAIL $what\n";
        } else {
            echo "ok   $what\n";
        }
    }

    function ask($answers = [])
    {
        Backend::$answers = $answers;
        Backend::$asked = [];
    }

    const UUID = '11111111-1111-4111-8111-111111111111';
    $unread = 'No answer could be read.';

    /* the status */
    ask(['hotspotpolicy status' => json_encode(['status' => 'ok', 'policies' => []])]);
    check((new ServiceController())->statusAction() === ['status' => 'ok', 'policies' => []], 'status: the script\'s answer passed on');
    foreach (['not json', '[]', '"ok"', null] as $bad) {
        ask(['hotspotpolicy status' => $bad]);
        check(((new ServiceController())->statusAction()['errors'] ?? null) === [$unread],
            'status: an answer that is no object (' . json_encode($bad) . ') said as unread');
    }

    /* Apply */
    $applied = json_encode(['status' => 'ok', 'changes' => ['pipe 10000: Guests, download IPv4 made']]);
    $cut = json_encode(['status' => 'ok', 'cut' => 2]);
    $reloaded = ['filter reload skip_alias' => "OK\n\n"];
    ask(['hotspotpolicy apply' => $applied, 'hotspotpolicy cut' => $cut] + $reloaded);
    $got = (new ServiceController())->reconfigureAction();
    check(Backend::$asked === ['hotspotpolicy apply', 'filter reload skip_alias', 'hotspotpolicy cut'],
        'Apply: the pipes, then the filter, then the cut');
    $ok = $got['status'] === 'ok' && $got['changes'] === ['pipe 10000: Guests, download IPv4 made'];
    $ok = $ok && $got['cut'] === ['status' => 'ok', 'cut' => 2] && !isset($got['errors']);
    check($ok, 'Apply: what changed and what was cut');
    /* the reload's program ended in an error; configd gave no answer, or none in time */
    $unfinished = 'Filter reload did not finish.';
    foreach (["Error (1)\n\n" => $unfinished . ' Error (1)', '' => $unfinished] as $said => $line) {
        ask(['hotspotpolicy apply' => $applied, 'hotspotpolicy cut' => $cut, 'filter reload skip_alias' => $said]);
        $got = (new ServiceController())->reconfigureAction();
        $ok = $got['status'] === 'failed' && ($got['errors'] ?? null) === [$line];
        $ok = $ok && $got['changes'] === ['pipe 10000: Guests, download IPv4 made'];
        check($ok, 'Apply, the reload answering ' . json_encode($said) . ': failed, and said, with what the pipes did');
        $ok = end(Backend::$asked) === 'hotspotpolicy cut' && $got['cut'] === ['status' => 'ok', 'cut' => 2];
        check($ok, '... the cut made all the same: it looks for the new rules itself');
    }
    /* pf refused the rules, which the reload does not say: the cut found the old ones there to the end */
    $kept = ['status' => 'ok', 'cut' => 1, 'settled' => false, 'notes' => ['pf did not hold the rules Apply expects']];
    $bad = ['status' => 'failed', 'errors' => ['pf\'s states could not be read: nothing was cut'], 'cut' => 0];
    $none = ['status' => 'failed', 'errors' => [$unread]];
    foreach ([[$kept, $kept], [$bad, $bad], [null, $none]] as list($answer, $want)) {
        $text = $answer === null ? '' : json_encode($answer);
        ask(['hotspotpolicy apply' => $applied, 'hotspotpolicy cut' => $text] + $reloaded);
        $got = (new ServiceController())->reconfigureAction();
        $ok = $got['status'] === 'failed' && $got['cut'] === $want;
        check($ok, 'Apply, the cut answering ' . json_encode($answer) . ': failed, its own words handed on');
    }
    $text = json_encode(['settled' => true] + $kept);
    ask(['hotspotpolicy apply' => $applied, 'hotspotpolicy cut' => $text] + $reloaded);
    $got = (new ServiceController())->reconfigureAction();
    check($got['status'] === 'ok', 'Apply, the new rules found in pf: done, whatever the cut notes');
    ask(['hotspotpolicy apply' => json_encode(['status' => 'failed', 'errors' => ['pipe 10000 is not in dummynet']])]);
    $got = (new ServiceController())->reconfigureAction();
    check(Backend::$asked === ['hotspotpolicy apply'] && $got['errors'] === ['pipe 10000 is not in dummynet'],
        'Apply, its first step failed: no filter reload, no cut, the failure said');
    ask(['hotspotpolicy apply' => null]);
    $got = (new ServiceController())->reconfigureAction();
    check(Backend::$asked === ['hotspotpolicy apply'] && $got['status'] === 'failed', 'Apply, no answer from its first step: nothing more done');
    $get = new ServiceController();
    $get->request->post = false;
    ask();
    check($get->reconfigureAction() === ['status' => 'failed'] && Backend::$asked === [], 'Apply by GET: nothing done');

    /* taking a policy's pipes back */
    ask(["hotspotpolicy reclaim '" . UUID . "'" => $applied, 'hotspotpolicy cut' => $cut] + $reloaded);
    $got = (new ServiceController())->reclaimAction(UUID);
    check(Backend::$asked === ["hotspotpolicy reclaim '" . UUID . "'", 'filter reload skip_alias', 'hotspotpolicy cut'] &&
        $got['status'] === 'ok', 'taken back: the policy\'s id passed quoted, then the rest of an Apply');
    foreach (['', 'x; reboot', '../../etc', str_repeat('a', 36), UUID . 'x'] as $bad) {
        ask();
        $got = (new ServiceController())->reclaimAction($bad);
        check($got['status'] === 'failed' && Backend::$asked === [], 'taken back with "' . $bad . '": refused, configd not asked');
    }
    ask();
    check($get->reclaimAction(UUID) === ['status' => 'failed'] && Backend::$asked === [], 'taken back by GET: nothing done');

    /* Settings' save */
    $settings = new SettingsController();
    $settings->request->data = ['hotspotpolicy' => ['general' => ['enabled' => '1', 'tag' => 'hotspot_limit'],
        'policies' => ['policy' => [UUID => ['pipes' => 'down4=' . UUID . ':0123456789abcdef']]]]];
    $got = $settings->setAction();
    check($settings->model->set === ['general' => ['enabled' => '1', 'tag' => 'hotspot_limit']] && $settings->saved &&
        $got === ['result' => 'saved'], 'Settings\' save: the general section alone, whatever else is posted, and saved');
    $nothing = new SettingsController();
    $nothing->request->data = ['hotspotpolicy' => 'x'];
    $nothing->setAction();
    check($nothing->model->set === ['general' => []], 'Settings\' save of something that is no section: nothing of it taken');
    $get = new SettingsController();
    $get->request->post = false;
    check($get->setAction() === ['result' => 'failed'] && $get->model->set === null, 'Settings\' save by GET: nothing done');

    /* the policies */
    $settings = new SettingsController();
    $settings->model->rows = [UUID => 'down4=' . UUID . ':0123456789abcdef'];
    check($settings->searchPoliciesAction() === ['search', 'policies.policy', ['enabled', 'zone', 'destinations', 'download',
        'upload', 'inspect', 'description'], 'zone'], 'the grid: the policies\' fields, inspection among them, sorted by zone');
    check($settings->getPolicyAction('u1') === ['get', 'policy', 'policies.policy', 'u1'] &&
        $settings->delPolicyAction('u1') === ['del', 'policies.policy', 'u1'] &&
        $settings->togglePolicyAction('u1', '0') === ['toggle', 'policies.policy', 'u1', '0'],
        'the dialog: get, delete and toggle on policies.policy, posted as "policy"');
    check($settings->addPolicyAction() === ['add', 'policy', 'policies.policy', ['pipes' => '']],
        'a new policy: no record of pipes, whatever is posted');
    check($settings->setPolicyAction(UUID) === ['set', 'policy', 'policies.policy', UUID, ['pipes' => 'down4=' . UUID .
        ':0123456789abcdef']], 'a policy saved: its record of pipes kept as Apply wrote it, whatever is posted');
    Config::$asked = [];
    $settings->setPolicyAction(UUID);
    $ok = Config::$asked === ['lock', 'read'];
    check($ok, 'a policy saved: OPNsense\'s lock, then that record read - an Apply under way has written it by then');
    check($settings->setPolicyAction('22222222-2222-4222-8222-222222222222')[4] === ['pipes' => ''],
        'a policy saved that is not there yet: no record of pipes');

    /* the page */
    $index = new IndexController();
    $index->indexAction();
    check($index->view->generalForm === 'form:general' && $index->view->formDialogPolicy === 'form:dialogPolicy' &&
        $index->view->picked === 'OPNsense/HotspotPolicy/index', 'the page: its two forms and its view');

    echo $failed ? "$failed of $checks checks failed\n" : "$checks checks passed\n";
    exit($failed ? 1 : 0);
}
