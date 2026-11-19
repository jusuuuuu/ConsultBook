/**
 * ConsultBook - Name Extension UI
 *
 * Show the custom field only when
 * "Other" is selected.
 */

document.addEventListener('DOMContentLoaded', () => {

    const select = document.getElementById('name_ext');

    const group = document.getElementById(
        'name_ext_other_group'
    );

    const input = document.getElementById(
        'name_ext_other'
    );

    if (!select || !group || !input) {
        return;
    }

    function updateExtensionField() {

        const isOther = select.value === 'Other';

        group.hidden = !isOther;

        input.required = isOther;

        if (!isOther) {
            input.value = '';
        }
    }

    select.addEventListener(
        'change',
        updateExtensionField
    );

    updateExtensionField();

});
